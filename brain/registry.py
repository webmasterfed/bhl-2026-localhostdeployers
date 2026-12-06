"""Tool registry: merges sensing/knowledge tools + submit_verdict, dispatches with events and audit."""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from brain import validate
from brain.backend import load_backend

log = logging.getLogger("brain.registry")
Emit = Callable[[dict], Awaitable[None]]
MAX_LLM_HUNK_LINES = 60


def parse_iso(ts) -> datetime | None:
    try:
        return datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class RunContext:
    """What the model has seen in this run; the basis for verdict validation."""
    change_id: str | None = None
    changes: dict[str, dict] = field(default_factory=dict)        # FULL changes (never truncated)
    seen_sources: set[tuple[str, str]] = field(default_factory=set)
    classifier_pred: dict | None = None                            # the classifier's prediction for this change
    classifier_score: float | None = None                          # overall P(attack), set by the judge
    agent_tool_calls: int = 0                                      # tool calls the agent made (not submit_verdict)
    verdict: dict | None = None                                    # saved verdict, if submit_verdict succeeded
    last_error: list[str] = field(default_factory=list)

    def observe(self, tool: str, result: Any) -> None:
        if not isinstance(result, dict) or "error" in result:
            return
        if tool == "get_change" and "change_id" in result:
            self.changes[result["change_id"]] = copy.deepcopy(result)
        elif tool == "list_pending_changes":
            for c in result.get("changes", []):
                self.changes[c["change_id"]] = copy.deepcopy(c)
        elif tool == "search_playbooks":
            self.seen_sources.update((r["source_file"], r["section"]) for r in result.get("results", []))
        elif tool == "get_technique" and result.get("source_file"):
            self.seen_sources.add((result["source_file"], result.get("section", "")))


SUBMIT_VERDICT_SPEC = {
    "name": "submit_verdict",
    "description": "Submit your final verdict (SAFE, REVIEW or DANGEROUS) for the change. Evidence = hunk_id + "
                   "line number of changed lines; sources only from search_playbooks/get_technique results.",
    "parameters": {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": list(validate.VERDICTS)},
            "confidence": {"type": "string", "enum": list(validate.CONFIDENCES)},
            "reason": {"type": "string", "description": "1-3 sentences"},
            "evidence": {"type": "array", "description": "changed lines that prove the verdict: hunk_id + line number "
                         "(the number shown before the line); do not copy the text", "items": {
                "type": "object", "properties": {"hunk_id": {"type": "integer"}, "line": {"type": "integer"}},
                "required": ["hunk_id", "line"]}},
            "sources": {"type": "array", "items": {"type": "object", "properties": {
                "source_file": {"type": "string"}, "section": {"type": "string"},
                "technique_id": {"type": "string"}}, "required": ["source_file", "section"]}},
            "recommended_action": {"type": "object", "properties": {
                "type": {"type": "string", "enum": list(validate.ACTION_TYPES)},
                "hunk_ids": {"type": "array", "items": {"type": "integer"}}}, "required": ["type"]},
            "hunk_verdicts": {"type": "array", "description": "optional: verdict per hunk",
                              "items": {"type": "object", "properties": {
                                  "hunk_id": {"type": "integer"},
                                  "verdict": {"type": "string", "enum": list(validate.VERDICTS)}}}},
        },
        "required": ["verdict", "confidence", "reason", "evidence", "sources", "recommended_action"],
    },
}

_TITLES: dict[str, tuple[Callable[[dict], str], str]] = {
    "list_pending_changes": (lambda a: "Checking pending changes", "read"),
    "get_change": (lambda a: f"Reading change {a.get('change_id', '?')}", "read"),
    "get_file_history": (lambda a: f"Reading history of {a.get('path', '?')}", "read"),
    "get_status": (lambda a: "Checking watcher status", "read"),
    "get_change_notes": (lambda a: "Checking change notes" + (f" for {a['path']}" if a.get("path") else ""), "read"),
    "get_related_changes": (lambda a: f"Looking for changes around {a.get('change_id', '?')}", "read"),
    "search_playbooks": (lambda a: f"Searching playbooks: {str(a.get('query', ''))[:60]}", "search"),
    "get_technique": (lambda a: f"Looking up technique {a.get('technique_id', '?')}", "search"),
    "classify_change": (lambda a: f"Scoring {a.get('change_id', '?')} with the trained classifier", "think"),
    "submit_verdict": (lambda a: f"Submitting verdict for {a.get('change_id', '?')}", "other"),
}


def summarize(tool: str, result: Any) -> str:
    if not isinstance(result, dict):
        return "done"
    if "error" in result:
        return f"error: {str(result['error'])[:80]}"
    if tool == "get_change":
        n = sum(1 for h in result.get("hunks", []) for ln in h["lines"] if ln["op"] != " ")
        if result.get("looks_encrypted"):
            return "high-entropy file, looks encrypted"
        return f"{len(result.get('hunks', []))} hunk(s), {n} line(s) changed"
    if tool == "list_pending_changes":
        return f"{len(result.get('changes', []))} pending change(s)"
    if tool == "get_change_notes":
        return f"{len(result.get('notes', []))} note(s)"
    if tool == "get_related_changes":
        return (f"{len(result.get('related', []))} other change(s) in the window; "
                f"file changed {result.get('file_changed_before', 0)}x before")
    if tool == "search_playbooks":
        r = result.get("results", [])
        return f"{len(r)} result(s)" + (f", top: {r[0].get('technique_id') or r[0]['section']}" if r else "")
    if tool == "get_technique":
        return f"{result.get('technique_id')} {result.get('name', '')}".strip()
    if tool == "get_file_history":
        return f"{len(result.get('items', []))} earlier change(s)"
    if tool == "get_status":
        return f"{result.get('pending', 0)} pending, {result.get('judged', 0)} judged"
    if tool == "classify_change":
        p = result.get("p_malicious", 0.0)
        return f"P(attack) {p * 100:.1f}%" + (f", most likely {result.get('technique')} ({result.get('label')})"
                                              if p >= 0.15 else ", looks routine")
    if tool == "submit_verdict":
        return f"verdict {result.get('verdict_id')} saved" if result.get("ok") else \
            f"rejected: {len(result.get('errors', []))} validation error(s)"
    return "done"


def resolve_evidence(evidence, change: dict):
    """Fill evidence text from the FULL change when the model gave a (hunk_id, line) reference instead of text."""
    if not isinstance(evidence, list):
        return evidence
    out = []
    for e in evidence:
        if isinstance(e, dict) and not e.get("text") and isinstance(e.get("line"), int):
            lines = validate.hunk_texts(change, e.get("hunk_id"))
            if 1 <= e["line"] <= len(lines):
                e = {"hunk_id": e["hunk_id"], "text": lines[e["line"] - 1]}
        elif isinstance(e, dict) and "line" in e:
            e = {k: v for k, v in e.items() if k != "line"}
        out.append(e)
    return out


def truncate_for_llm(result: Any, max_lines: int = MAX_LLM_HUNK_LINES) -> Any:
    """Cap hunk lines in change dicts sent to the model (full copy stays in RunContext)."""
    def cut(change: dict) -> dict:
        total = sum(len(h["lines"]) for h in change.get("hunks", []))
        if total <= max_lines:
            return change
        c = copy.deepcopy(change)
        left, hunks = max_lines, []
        for h in c["hunks"]:
            if left <= 0:
                break
            h["lines"] = h["lines"][:left]
            left -= len(h["lines"])
            hunks.append(h)
        c["hunks"] = hunks
        c["diff_truncated"] = True
        c["note"] = f"diff shortened for you: showing {max_lines} of {total} lines"
        return c

    if isinstance(result, dict):
        if "hunks" in result:
            return cut(result)
        if "changes" in result:
            return {**result, "changes": [cut(c) for c in result["changes"]]}
    return result


class Registry:
    def __init__(self, config: dict, backend=None):
        self.config = config
        self.backend = backend or load_backend()
        self.tools: dict[str, dict] = {t["name"]: t for t in
                                       list(self.backend.sensing_tools) + list(self.backend.knowledge_tools)}
        self._n = 0
        if "get_change" in self.tools:
            self.tools["classify_change"] = self._classifier_tool()
            self.tools["get_related_changes"] = self._related_tool()

    def _classifier_tool(self) -> dict:
        get_change = self.tools["get_change"]["fn"]

        def classify_change(change_id: str) -> dict:
            from brain import classifier
            change = get_change(change_id=change_id)
            if not isinstance(change, dict) or "error" in change:
                return change if isinstance(change, dict) else {"error": "get_change failed"}
            try:
                return classifier.predict_change(change)
            except classifier.ModelMissing as exc:
                return {"error": str(exc)}

        return {"name": "classify_change", "fn": classify_change,
                "description": "Score a change with the trained change classifier: for each hunk, the probability "
                               "that it is an attack, the most likely MITRE ATT&CK technique, the line that drove "
                               "the score and the strongest signals.",
                "parameters": {"type": "object", "properties": {"change_id": {"type": "string"}},
                               "required": ["change_id"]}}

    def _related_tool(self) -> dict:
        get_change = self.tools["get_change"]["fn"]
        backend = self.backend

        def get_related_changes(change_id: str, window_minutes: int = 10) -> dict:
            """Read-only: other changes within +-window of this one, and how often this file changed before."""
            change = get_change(change_id=change_id)
            if not isinstance(change, dict) or "error" in change:
                return change if isinstance(change, dict) else {"error": "get_change failed"}
            try:
                window = max(1, min(int(window_minutes), 24 * 60))
            except (TypeError, ValueError):
                window = 10
            lister = getattr(backend, "list_changes", None)
            if lister is None:
                return {"error": "listing changes is not available"}
            t0 = parse_iso(change.get("detected_at"))
            related, before = [], 0
            for c in lister(500):
                if c.get("change_id") == change.get("change_id"):
                    continue
                t = parse_iso(c.get("detected_at"))
                if t is not None and t0 is not None and abs((t - t0).total_seconds()) <= window * 60:
                    vs = backend.get_verdicts(c["change_id"]) or []
                    related.append({"change_id": c["change_id"], "path": c.get("path"), "kind": c.get("kind"),
                                    "detected_at": c.get("detected_at"),
                                    "verdict": vs[-1].get("verdict") if vs else None})
                if c.get("path") == change.get("path") and t is not None and t0 is not None and t < t0:
                    before += 1
            related.sort(key=lambda r: r["detected_at"] or "")
            return {"change_id": change["change_id"], "path": change.get("path"), "window_minutes": window,
                    "related": related[:20], "file_changed_before": before}

        return {"name": "get_related_changes", "fn": get_related_changes,
                "description": "Read-only context for a change: other file changes detected within a time window "
                               "around it (path, kind, verdict if judged) and how often this file changed before. "
                               "Many files changing together suggests an attack or a deployment.",
                "parameters": {"type": "object", "properties": {
                    "change_id": {"type": "string"},
                    "window_minutes": {"type": "integer", "description": "default 10"}},
                    "required": ["change_id"]}}

    # -- schema ------------------------------------------------------------
    def ollama_tools(self, include_submit: bool = True, only: list[str] | None = None) -> list[dict]:
        specs = [{k: t[k] for k in ("name", "description", "parameters")} for t in self.tools.values()]
        if include_submit:
            specs.append(SUBMIT_VERDICT_SPEC)
        if only is not None:
            specs = [s for s in specs if s["name"] in only]
        return [{"type": "function", "function": s} for s in specs]

    def _audit(self, action: str, details: dict, actor: str = "agent") -> None:
        try:
            self.backend.audit(actor, action, details)
        except Exception as exc:  # noqa: BLE001 - auditing must never break the agent
            log.warning("audit %s failed: %s", action, exc)

    def audit(self, action: str, details: dict, actor: str = "agent") -> None:
        self._audit(action, details, actor)

    # -- dispatch ----------------------------------------------------------
    @staticmethod
    def _clean_args(spec_params: dict, args: dict) -> dict:
        props = spec_params.get("properties", {})
        out = {}
        for k, v in (args or {}).items():
            if k not in props:
                continue
            if props[k].get("type") == "integer" and isinstance(v, str) and v.strip().lstrip("-").isdigit():
                v = int(v)
            out[k] = v
        return out

    async def dispatch(self, name: str, args: dict, ctx: RunContext, emit: Emit) -> dict:
        """Run one tool call. Returns the FULL result dict (use truncate_for_llm before sending to the model)."""
        self._n += 1
        tid = f"t{self._n}"
        args = dict(args or {})
        if name == "submit_verdict":
            args["change_id"] = ctx.change_id          # injected, never asked from the LLM
        title, kind = _TITLES.get(name, (lambda a: f"Running {name}", "other"))
        await emit({"type": "tool_start", "id": tid, "tool": name, "title": title(args), "kind": kind})
        t0 = time.perf_counter()
        try:
            if name == "submit_verdict":
                result = await self._submit_verdict(args, ctx)
            elif name in self.tools:
                tool = self.tools[name]
                args = self._clean_args(tool["parameters"], args)
                result = await asyncio.to_thread(tool["fn"], **args)
                if not isinstance(result, dict):
                    result = {"error": f"tool {name} returned {type(result).__name__}"}
            else:
                result = {"error": f"unknown tool {name!r}"}
        except Exception as exc:  # noqa: BLE001 - tools must never raise, but be safe
            log.exception("tool %s raised", name)
            result = {"error": f"{type(exc).__name__}: {exc}"}
        latency_ms = int((time.perf_counter() - t0) * 1000)
        ctx.observe(name, result)
        ok = "error" not in result and result.get("ok", True) is not False
        summary = summarize(name, result)
        await emit({"type": "tool_end", "id": tid, "status": "completed" if ok else "failed", "summary": summary})
        self._audit("tool_called", {"tool": name, "args": args, "ok": ok, "result_summary": summary,
                                    "latency_ms": latency_ms})
        return result

    async def _submit_verdict(self, args: dict, ctx: RunContext) -> dict:
        cid = ctx.change_id
        change = ctx.changes.get(cid) if cid else None
        if not change:
            return {"ok": False, "errors": [f"change {cid!r} has not been loaded with get_change in this run"]}
        v = {k: x for k, x in args.items() if k != "change_id"}
        v["evidence"] = resolve_evidence(v.get("evidence"), change)
        v.pop("matched_note_ids", None)                 # change notes are not part of verdicts any more
        v.update({"decided_by": "agent", "classifier_score": ctx.classifier_score,
                  "tool_calls": ctx.agent_tool_calls})
        errors = validate.validate_verdict(v, change, ctx.seen_sources)
        errors += validate.check_agent_escalation(v, ctx.classifier_pred)
        if errors:
            ctx.last_error = errors
            self._audit("verdict_saved", {"verdict_id": None, "change_id": cid, "verdict": v.get("verdict"),
                                          "valid": False, "validation_errors": errors})
            return {"ok": False, "errors": errors}
        final = validate.normalise(v, change)
        return {"ok": True, **self.save_verdict(cid, final, ctx)}

    def save_verdict(self, change_id: str, verdict: dict, ctx: RunContext | None = None,
                     errors: list[str] | None = None, valid: bool = True) -> dict:
        full = {"change_id": change_id, **{k: verdict[k] for k in (
            "verdict", "confidence", "reason", "evidence", "sources", "recommended_action")},
            "decided_by": verdict.get("decided_by", "rules"), "classifier_score": verdict.get("classifier_score"),
            **({"tool_calls": verdict["tool_calls"]} if verdict.get("tool_calls") is not None else {}),
            "created_at": now_iso()}
        vid = self.backend.save_verdict(full)
        full["verdict_id"] = vid or full.get("verdict_id")
        ordered = {"verdict_id": full["verdict_id"], **{k: full[k] for k in full if k != "verdict_id"}}
        if ctx is not None:
            ctx.verdict = ordered
        self._audit("verdict_saved", {"verdict_id": ordered["verdict_id"], "change_id": change_id,
                                      "verdict": ordered["verdict"], "valid": valid,
                                      "validation_errors": errors or []})
        return {"verdict_id": ordered["verdict_id"]}
