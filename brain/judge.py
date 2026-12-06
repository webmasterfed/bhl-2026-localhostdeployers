"""Judges one change (decision_engine "hybrid").

Routing, cheapest and most certain first:
  1. looks_encrypted                      -> DANGEROUS, decided by rules (T1486), restore the file
  2. the trained classifier scores every changed line; overall = worst hunk
       >= 0.85  DANGEROUS, decided by the classifier (revert the flagged hunks, cite the technique)
       <= 0.15  SAFE,      decided by the classifier (accept)
     (the local LLM only writes a 1-2 sentence explanation of those two outcomes)
  3. anything in between -> the agent: the LLM with tools (playbooks, techniques, file history, related
     changes) must end with submit_verdict. Model down -> REVIEW decided by rules.
  4. every verdict is validated by code; invalid twice -> REVIEW, ask the operator.
Change notes play no part in any of this.
"""
from __future__ import annotations

import asyncio
import json
import time
import logging
import re
from typing import Awaitable, Callable

from brain import classifier, prompts, validate
from brain.llm import LLMUnavailable
from brain.registry import Registry, RunContext, truncate_for_llm

log = logging.getLogger("brain.judge")
Emit = Callable[[dict], Awaitable[None]]

LEVEL = {"SAFE": "green", "REVIEW": "yellow", "DANGEROUS": "red"}
MAX_SUBMIT_FAILURES = 2
AGENT_TOOLS = ["submit_verdict", "search_playbooks", "get_technique", "get_file_history", "get_related_changes"]
UNAVAILABLE_TEXT = "⚠️ Local model unavailable — uncertain changes are marked REVIEW for you to decide.\n"
EXPLAIN_SYSTEM = (
    "You explain a security verdict to an operator in 1-2 short plain sentences. The verdict is already decided: "
    "do not change it, do not add numbers or probabilities, do not invent facts. Use only the changed lines and "
    "the technique entry you are given. For DANGEROUS say what the changed line does and why that helps an attacker; "
    "never call it routine, normal or legitimate. For SAFE say what was changed and that nothing in it looks like an "
    "attack; quote values exactly as shown and do not invent any.")
_CONTRADICTS = re.compile(r"\b(routine|harmless|benign|legitimate|normal (?:admin|maintenance|operation))", re.I)


def _pct(p: float) -> str:
    return f"{p * 100:.0f}%"


async def _llm_call(llm, registry: Registry, messages: list, tools: list | None, step: int):
    resp = await llm.chat(messages, tools)
    registry.audit("llm_called", {"model": resp.model or getattr(llm, "model", ""), "step": step,
                                  "latency_ms": int(resp.latency * 1000),
                                  "prompt_tokens": resp.prompt_eval_count, "completion_tokens": resp.eval_count})
    return resp


# ------------------------------------------------------------------------------------- sources
async def _source_for(tid: str, search: dict, ctx: RunContext, emit: Emit, registry: Registry) -> dict | None:
    """A citable source for technique `tid`: a runbook section a search returned, else the MITRE entry.
    Every one is returned by a tool in this run (so it passes validation)."""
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


async def _technique_entry(tid: str, ctx: RunContext, emit: Emit, registry: Registry) -> tuple[dict, dict | None]:
    """(technique entry, citable source) for the classifier's predicted technique: get_technique first,
    a playbook search by id as the fallback for the source."""
    tech = await registry.dispatch("get_technique", {"technique_id": tid}, ctx, emit)
    if "error" not in tech and tech.get("source_file"):
        return tech, {"source_file": tech["source_file"], "section": tech.get("section", ""),
                      "technique_id": tech.get("technique_id", tid)}
    return ({} if "error" in tech else tech), await _source_for(tid, {}, ctx, emit, registry)


# ------------------------------------------------------------------------------ classifier output
def _clip(text: str, limit: int = 160) -> str:
    """Shorten a long line for the explanation prompt, keeping its head and tail (keys end in user@host)."""
    text = validate.norm(text)
    return text if len(text) <= limit else f"{text[:limit // 2]} … {text[-limit // 2:]}"


def _flagged(pred: dict | None, min_p: float) -> list[dict]:
    """Hunks whose worst line scores >= min_p."""
    return [h for h in (pred or {}).get("hunks", []) if h["p_malicious"] >= min_p and h.get("hunk_id") is not None]


def _evidence(pred: dict | None, min_p: float, limit: int = 4) -> list[dict]:
    """The changed lines that scored >= min_p (hunk_id + exact text), worst first."""
    rows = [(ln["p_malicious"], h["hunk_id"], ln["text"]) for h in _flagged(pred, min_p)
            for ln in h.get("lines", []) if ln["p_malicious"] >= min_p and ln.get("text")]
    rows.sort(key=lambda r: -r[0])
    return [{"hunk_id": hid, "text": text} for _p, hid, text in rows[:limit]]


def _safe_evidence(pred: dict | None, limit: int = 4) -> list[dict]:
    """For a classifier SAFE verdict: the lowest-risk changed line of each hunk (exact text) with its score,
    so the card shows what was actually scored instead of 'Evidence: none'."""
    out = []
    for h in (pred or {}).get("hunks", []):
        rows = [ln for ln in h.get("lines", []) if ln.get("text") and ln.get("p_malicious") is not None]
        if h.get("hunk_id") is not None and rows:
            ln = min(rows, key=lambda r: r["p_malicious"])
            out.append({"hunk_id": h["hunk_id"], "text": ln["text"], "score": round(float(ln["p_malicious"]), 3)})
    return out[:limit]


def _changed_lines(pred: dict | None, change: dict, min_p: float, limit: int = 6) -> list[str]:
    ev = _evidence(pred, min_p, limit)
    if ev:
        return [_clip(e["text"]) for e in ev]
    return [_clip(ln["text"]) for h in change.get("hunks", []) for ln in h["lines"] if ln["op"] == "+"][:limit]


def _template_reason(change: dict, pred: dict, kind: str, tid: str | None, label: str, tech: dict) -> str:
    lines = _changed_lines(pred, change, 0.5 if kind == "DANGEROUS" else 0.0, 1)
    shown = f" `{_clip(lines[0], 90)}`" if lines else ""
    if kind == "DANGEROUS":
        what = (tech.get("name") or label or "an attack technique")
        return (f"{change['path']} changed in a way that matches {what} ({tid}):{shown}. "
                "See the cited playbook before accepting it.")
    return f"{change['path']} changed in a routine way that looks like normal maintenance:{shown}."


async def _explain(change: dict, pred: dict, kind: str, tid: str | None, label: str, tech: dict, llm,
                   registry: Registry, config: dict) -> str:
    """1-2 sentences from the diff + the technique entry (no tools). Template sentence when the model
    is down, slow or off."""
    fallback = _template_reason(change, pred, kind, tid, label, tech)
    if llm is None or not config.get("llm_explains", True):
        return fallback
    facts = {"file": change["path"], "verdict": kind,
             "changed_lines": _changed_lines(pred, change, 0.5 if kind == "DANGEROUS" else 0.0),
             "technique": ({"id": tid, "name": tech.get("name") or label,
                            "description": str(tech.get("description", ""))[:400]} if tid and kind == "DANGEROUS"
                           else None)}
    messages = [{"role": "system", "content": EXPLAIN_SYSTEM},
                {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}]
    try:
        resp = await asyncio.wait_for(_llm_call(llm, registry, messages, None, 1),
                                      timeout=float(config.get("explain_timeout_seconds", 20)))
    except (LLMUnavailable, asyncio.TimeoutError) as exc:
        log.info("no LLM explanation: %s", exc)
        return fallback
    except Exception as exc:  # noqa: BLE001 - an explanation must never break judging
        log.warning("LLM explanation failed: %s", exc)
        return fallback
    text = re.sub(r"\s+", " ", (resp.content or "")).strip()
    if kind == "DANGEROUS" and _CONTRADICTS.search(text):      # the model contradicted the verdict: use the template
        log.info("LLM explanation contradicts DANGEROUS, using the template: %s", text[:100])
        return fallback
    return text[:400] or fallback


# ------------------------------------------------------------------------------------- routes
def _encrypted_verdict(change: dict, technique: dict, search: dict) -> dict:
    src = None
    if technique.get("source_file"):
        src = {"source_file": technique["source_file"], "section": technique.get("section", ""),
               "technique_id": technique.get("technique_id", "T1486")}
    elif search.get("results"):
        r = search["results"][0]
        src = {"source_file": r["source_file"], "section": r["section"], "technique_id": r.get("technique_id")}
    return {
        "verdict": "DANGEROUS", "confidence": "high",
        "reason": (f"{change['path']} now looks encrypted (entropy {change.get('entropy_before')} -> "
                   f"{change.get('entropy_after')}), matching Data Encrypted for Impact (T1486). Restore from backup."),
        "evidence": [], "sources": [src] if src else [], "recommended_action": {"type": "restore_file"},
        "decided_by": "rules", "classifier_score": None,
    }


async def _classifier_decision(change: dict, pred: dict, ctx: RunContext, emit: Emit, registry: Registry,
                               llm, config: dict) -> dict | None:
    """DANGEROUS / SAFE verdict when the score is decisive, None when the agent must decide."""
    th = pred["thresholds"]
    p = pred["p_malicious"]
    has_hunks = bool(change.get("hunks"))
    if p >= th["theirs"]:
        tid, label = pred["technique"], pred["label"]
        tech, src = await _technique_entry(tid, ctx, emit, registry)
        bad = sorted(h["hunk_id"] for h in _flagged(pred, 0.5)) if has_hunks else []
        verdict = {
            "verdict": "DANGEROUS", "confidence": "high" if p >= 0.97 else "medium",
            "reason": await _explain(change, pred, "DANGEROUS", tid, label, tech, llm, registry, config),
            "evidence": _evidence(pred, 0.5) if has_hunks else [], "sources": [src] if src else [],
            "recommended_action": {"type": "revert_hunks", "hunk_ids": bad} if bad else {"type": "restore_file"},
            "decided_by": "classifier", "classifier_score": p}
        return verdict
    if p <= th["ours"]:
        return {"verdict": "SAFE", "confidence": "high" if p <= 0.03 else "medium",
                "reason": await _explain(change, pred, "SAFE", None, "", {}, llm, registry, config),
                "evidence": _safe_evidence(pred) if has_hunks else [], "sources": [], "recommended_action": {"type": "accept"},
                "decided_by": "classifier", "classifier_score": p}
    return None


async def _force_submit(messages: list, ctx: RunContext, emit: Emit, registry: Registry, llm, step: int,
                        errors: list[str]) -> list[str]:
    """Last chance: only `submit_verdict` is offered. [] = a valid verdict was saved, else the errors (-> REVIEW)."""
    messages.append({"role": "user", "content": "Stop investigating. Call submit_verdict now with what you already "
                                                "have; if you cannot tell, submit REVIEW with recommended_action ask_human."})
    resp = await _llm_call(llm, registry, messages, registry.ollama_tools(only=["submit_verdict"]), step)
    for call in resp.tool_calls:
        if call["name"] == "submit_verdict":
            result = await registry.dispatch("submit_verdict", call["arguments"], ctx, emit)
            if result.get("ok"):
                return []
            return list(result.get("errors", [])) or errors
    return errors or ["model did not submit a verdict when asked to stop"]


async def _agent(change: dict, pred: dict | None, ctx: RunContext, emit: Emit, registry: Registry, llm,
                 config: dict) -> list[str]:
    """Tool-calling loop. Returns [] when submit_verdict saved a verdict (ctx.verdict), else the errors.

    Loop guards: the same tool with the same arguments twice, a second get_related_changes, running past
    `agent_time_budget_seconds` or past `max_agent_steps` all stop the investigation and force a final submit
    (only submit_verdict offered); if that is invalid too the caller turns it into REVIEW."""
    messages = [{"role": "system", "content": prompts.AGENT_SYSTEM},
                {"role": "user", "content": prompts.agent_user_message(change, pred)}]
    tools = registry.ollama_tools(only=AGENT_TOOLS)
    max_steps = int(config.get("max_agent_steps", 8))
    budget = float(config.get("agent_time_budget_seconds", 45))
    t0 = time.monotonic()
    failures, nudged = 0, False
    seen_calls: set[tuple] = set()
    related_used = False
    stop = False
    errors: list[str] = []
    for step in range(1, max_steps + 1):
        if stop or time.monotonic() - t0 >= budget:
            return await _force_submit(messages, ctx, emit, registry, llm, step, errors)
        resp = await _llm_call(llm, registry, messages, tools, step)
        messages.append({"role": "assistant", "content": "" if resp.tool_calls else resp.content,
                         **({"tool_calls": [{"function": {"name": c["name"], "arguments": c["arguments"]}}
                                            for c in resp.tool_calls]} if resp.tool_calls else {})})
        if not resp.tool_calls:
            if nudged:
                return ["model did not call submit_verdict"]
            nudged = True
            messages.append({"role": "user", "content": "Call submit_verdict now with your verdict."})
            continue
        for call in resp.tool_calls:
            name = call["name"]
            key = (name, json.dumps(call["arguments"], sort_keys=True, default=str))
            if name != "submit_verdict" and (key in seen_calls or (name == "get_related_changes" and related_used)):
                stop = True            # a repeat (or a second related-changes lookup): enough investigation
                messages.append({"role": "tool", "tool_name": name,
                                 "content": json.dumps({"error": "already called; call submit_verdict now"})})
                continue
            seen_calls.add(key)
            if name == "get_related_changes":
                related_used = True
            if name != "submit_verdict":
                ctx.agent_tool_calls += 1
            result = await registry.dispatch(name, call["arguments"], ctx, emit)
            messages.append({"role": "tool", "tool_name": name,
                             "content": json.dumps(truncate_for_llm(result), ensure_ascii=False, default=str)})
            if name == "submit_verdict":
                if result.get("ok"):
                    return []
                failures += 1
                errors = list(result.get("errors", []))
                if failures >= MAX_SUBMIT_FAILURES:
                    return errors
    return await _force_submit(messages, ctx, emit, registry, llm, max_steps + 1, errors)


async def judge_change(change_id: str, emit: Emit, ctx: RunContext | None, *, registry: Registry, llm,
                       config: dict) -> dict | None:
    """Judge one change; saves the verdict, sets status 'judged', emits verdict + alert. Returns the verdict."""
    ctx = ctx or RunContext()
    ctx.change_id = change_id
    ctx.verdict = None
    ctx.classifier_score = None
    ctx.classifier_pred = None
    ctx.agent_tool_calls = 0
    plan = ctx.plan
    if plan:
        await plan.set("Read change", "in_progress")
    change = await registry.dispatch("get_change", {"change_id": change_id}, ctx, emit)
    if "error" in change:
        await emit({"type": "text", "text": f"Cannot judge {change_id}: {change['error']}\n"})
        return None

    if plan:
        await plan.set("Classify", "in_progress")
    verdict: dict | None = None
    errors: list[str] = []
    pred: dict | None = None
    forced_kw: dict = {"decided_by": "rules"}
    if change.get("looks_encrypted"):                                                    # 1. rules
        search = await registry.dispatch("search_playbooks", {
            "query": "ransomware data encrypted for impact T1486 " + change["path"], "k": 3}, ctx, emit)
        tech = await registry.dispatch("get_technique", {"technique_id": "T1486"}, ctx, emit)
        verdict = _encrypted_verdict(change, tech if "error" not in tech else {},
                                     search if "error" not in search else {})
        errors = validate.validate_verdict(verdict, change, ctx.seen_sources)
        if errors:
            verdict = None
    else:
        raw = await registry.dispatch("classify_change", {"change_id": change_id}, ctx, emit)   # 2. classifier
        if "error" in raw:
            log.warning("classifier unavailable: %s", raw["error"])
            await emit({"type": "text", "text": "⚠️ Classifier unavailable; the agent decides without scores.\n"})
        else:
            pred = raw
            ctx.classifier_score = pred["p_malicious"]
            ctx.classifier_pred = pred
            forced_kw = {"decided_by": "classifier", "classifier_score": pred["p_malicious"]}
            verdict = await _classifier_decision(change, pred, ctx, emit, registry, llm, config)
            if verdict is not None:
                errors = validate.validate_verdict(verdict, change, ctx.seen_sources)
                if errors:
                    log.warning("classifier verdict failed validation: %s", errors)
                    verdict = None
        if verdict is None and not errors:                                               # 3. agent
            if plan:
                await plan.set("Investigate", "in_progress")
            try:
                errors = await _agent(change, pred, ctx, emit, registry, llm, config)
                forced_kw = {"decided_by": "agent", "classifier_score": ctx.classifier_score}
            except LLMUnavailable as exc:
                log.warning("LLM unavailable: %s", exc)
                await emit({"type": "text", "text": UNAVAILABLE_TEXT})
                errors = [f"model unavailable: {exc}"]
                forced_kw = {"decided_by": "rules", "classifier_score": ctx.classifier_score}

    if plan:
        await plan.set("Validate", "in_progress")
    if ctx.verdict is None:                      # not yet saved by submit_verdict
        forced = verdict is None
        if forced:                               # 4. invalid twice / model down -> REVIEW, ask the operator
            if forced_kw["decided_by"] == "rules" and any("unavailable" in e for e in errors):
                why = (f"The local model is unavailable and the classifier score "
                       f"({_pct(ctx.classifier_score)}) is not decisive; please review this change."
                       if ctx.classifier_score is not None else
                       "The local model is unavailable and nothing else could decide; please review this change.")
            else:
                why = None
            verdict = validate.forced_review(change_id, errors, why, evidence=_evidence(pred, 0.15), **forced_kw)
        final = validate.normalise(verdict, change)
        registry.save_verdict(change_id, final, ctx, errors=errors if forced else [], valid=not forced)
    saved = ctx.verdict
    assert saved is not None
    if change.get("status") in ("pending", "processing"):     # never reopen a reverted/accepted change
        registry.backend.set_change_status(change_id, "judged")
    if plan:
        await plan.set("Validate", "completed")
    await emit({"type": "verdict", "verdict": saved})
    await emit({"type": "alert", "level": LEVEL[saved["verdict"]],
                "title": f"{saved['verdict']}: {change['path']}", "verdict_id": saved["verdict_id"]})
    return saved
