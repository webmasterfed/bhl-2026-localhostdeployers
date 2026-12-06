"""Brain: the in-process API used by the interface (CONTRACTS §8)."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Awaitable, Callable

from brain import prompts
from brain._config import load_config
from brain.judge import judge_change
from brain.plan import PlanTracker
from brain.llm import LLMUnavailable, OllamaClient
from brain.registry import Registry, RunContext, truncate_for_llm

log = logging.getLogger("brain.api")
Emit = Callable[[dict], Awaitable[None]]
AskPermission = Callable[[dict], Awaitable[str]]

_CHG = re.compile(r"\bchg_\d+\b", re.I)
_JUDGE_WORDS = re.compile(r"judge|ours|theirs|legit|explain|suspicious|malicious|check|analy[sz]e|ok\?|safe|why", re.I)
_JUDGE_ALL = re.compile(r"\b(judge|check|analy[sz]e|review)\b.*\b(all|pending)\b|\bjudge pending\b", re.I)
_REVERT = re.compile(r"\b(revert|undo|roll ?back|restore)\b", re.I)
_STATUS = re.compile(r"what('s| has| have)? changed|what changed|recent changes|\bstatus\b", re.I)


class Brain:
    # offer_action writes permission_requested / permission_answered itself; the interface
    # checks this flag so each permission is logged once, not twice.
    audits_permissions = True

    def __init__(self, config: dict | None = None, llm=None, registry: Registry | None = None):
        self.config = {**load_config(), **(config or {})}
        self.llm = llm or OllamaClient(self.config)
        self.registry = registry or Registry(self.config)
        self.backend = self.registry.backend
        self.poll_seconds = 2.0
        self.heartbeat_seconds = 300.0
        self._perm_n = 0
        self._history: dict[str, list[dict]] = {}

    # ------------------------------------------------------------------ helpers
    async def _call(self, fn, *args, **kwargs):
        return await asyncio.to_thread(fn, *args, **kwargs)

    def _tool(self, name: str, **kwargs) -> dict:
        return self.registry.tools[name]["fn"](**kwargs)

    # ------------------------------------------------------------ permission flow
    def _explanation(self, verdict: dict, action: dict) -> str:
        techs = ", ".join(sorted({s["technique_id"] for s in verdict.get("sources", []) if s.get("technique_id")}))
        tag = f"{verdict['verdict']}" + (f", {techs}" if techs else "")
        first = re.split(r"(?<=[.!?])\s", verdict.get("reason", "").strip(), maxsplit=1)[0][:140]
        verb = {"revert_hunks": "Reverts the change", "restore_file": "Restores the file from backup",
                "accept": "Accepts the change as the new baseline"}.get(action["type"], "Applies the action")
        return f"{verb} ({tag}). {first}".strip()

    async def offer_action(self, change: dict, verdict: dict, action: dict, emit: Emit,
                           ask_permission: AskPermission) -> str:
        """Preview -> ask -> run. Returns 'approved' | 'rejected' | 'error'."""
        cid, path = change["change_id"], change["path"]
        act = {"type": action["type"], "change_id": cid}
        if action["type"] == "revert_hunks":
            act["hunk_ids"] = list(action["hunk_ids"])
        prev = await self._call(self.backend.preview, cid, {k: v for k, v in act.items() if k != "change_id"})
        if "error" in prev:
            await emit({"type": "text", "text": f"⚠️ Cannot preview the action: {prev['error']}\n"})
            return "error"
        self._perm_n += 1
        n = len(act.get("hunk_ids", []))
        title = {"revert_hunks": f"Revert {n} hunk{'s' if n != 1 else ''} in {path}",
                 "restore_file": f"Restore {path} from backup",
                 "accept": f"Accept change to {path}"}[act["type"]]
        req = {"request_id": f"perm_{self._perm_n}", "title": title, "action": act, "path": prev.get("path", path),
               "old_text": prev.get("old_text", ""), "new_text": prev.get("new_text", ""),
               "explanation": self._explanation(verdict, act)}
        self.registry.audit("permission_requested", {"request_id": req["request_id"], "action": act})
        try:
            answer = await ask_permission(req)
        except Exception as exc:  # noqa: BLE001 - treat failures as a rejection
            log.warning("ask_permission failed: %s", exc)
            answer = "rejected"
        answer = "approved" if answer == "approved" else "rejected"
        self.registry.audit("permission_answered", {"request_id": req["request_id"], "action": act, "answer": answer},
                            actor="operator")
        if answer != "approved":
            await emit({"type": "text", "text": "Kept as is.\n"})
            return "rejected"
        return await self._execute(change, act, emit)

    async def _execute(self, change: dict, act: dict, emit: Emit) -> str:
        cid, path, t = change["change_id"], change["path"], act["type"]
        if t == "revert_hunks":
            res = await self._call(self.backend.revert_hunks, cid, act["hunk_ids"])
            ok = bool(res.get("ok"))
            msg = f"Reverted {len(res.get('reverted_hunks') or act['hunk_ids'])} hunk(s) in {path}." if ok else None
            audit = ("hunks_reverted", {"change_id": cid, "path": path, "hunk_ids": act["hunk_ids"], "ok": ok})
        elif t == "restore_file":
            res = await self._call(self.backend.restore_file, cid)
            ok = bool(res.get("ok"))
            msg = f"Restored {path} from backup {res.get('restored_from')}." if ok else None
            audit = ("file_restored", {"change_id": cid, "path": path, "ok": ok})
        else:
            res = await self._call(self.backend.accept_change, cid)
            ok = bool(res.get("ok"))
            msg = f"Accepted change {cid}." if ok else None
            audit = ("change_accepted", {"change_id": cid, "path": path, "ok": ok})
        if not self.backend.actions_self_audit:
            self.registry.audit(audit[0], audit[1], actor="agent")
        if ok:
            if not self.backend.actions_self_audit:
                status = {"revert_hunks": "reverted", "restore_file": "reverted", "accept": "accepted"}[t]
                await self._call(self.backend.set_change_status, cid, status)
            await emit({"type": "text", "text": msg + "\n"})
            return "approved"
        await emit({"type": "text", "text": f"⚠️ Action failed: {res.get('error') or 'unknown error'}\n"})
        return "error"

    def _action_for(self, change: dict, verdict: dict) -> dict | None:
        a = verdict.get("recommended_action", {})
        if a.get("type") in ("revert_hunks", "restore_file", "accept"):
            return a
        # ask_human: still offer reverting the unexplained hunks
        ids = [h["hunk_id"] for h in change.get("hunks", [])]
        flagged = sorted({e["hunk_id"] for e in verdict.get("evidence", []) if e.get("hunk_id") in ids})
        target = flagged or ids
        if verdict["verdict"] != "SAFE" and target:
            return {"type": "revert_hunks", "hunk_ids": target}
        return None

    async def judge_and_act(self, change_id: str, emit: Emit, ask_permission: AskPermission) -> dict | None:
        ctx = RunContext()
        ctx.plan = PlanTracker(emit)
        verdict = await judge_change(change_id, emit, ctx, registry=self.registry, llm=self.llm, config=self.config)
        if not verdict:
            await ctx.plan.finish()
            return None
        change = ctx.changes[change_id]
        if change.get("status") in ("reverted", "accepted"):
            await emit({"type": "text", "text": f"{change_id} was already {change['status']}; no action offered.\n"})
            return verdict
        action = self._action_for(change, verdict)
        if not action:
            await ctx.plan.finish()
            return verdict
        if (action["type"] == "accept" and verdict["verdict"] == "SAFE" and verdict["confidence"] == "high"
                and self.config.get("auto_accept_ours")):
            await self._execute(change, {"type": "accept", "change_id": change_id}, emit)
        elif action["type"] != "accept" or verdict["verdict"] == "SAFE":
            await ctx.plan.set("Ask operator", "in_progress")
            await self.offer_action(change, verdict, action, emit, ask_permission)
        await ctx.plan.finish()
        return verdict

    # ---------------------------------------------------------------- handle_prompt
    async def handle_prompt(self, session_id: str, text: str, emit: Emit, ask_permission: AskPermission) -> str:
        try:
            return await self._handle(session_id, text, emit, ask_permission)
        except asyncio.CancelledError:
            log.info("prompt cancelled")
            return "cancelled"

    async def _handle(self, session_id: str, text: str, emit: Emit, ask_permission: AskPermission) -> str:
        t = text.strip()
        low = t.lower()
        m = _CHG.search(t)
        if low.startswith("/report"):
            await emit({"type": "text", "text": "Incident report generation is not implemented yet.\n"})
            return "end_turn"
        if _JUDGE_ALL.search(low):
            await self._judge_pending(emit, ask_permission)
            return "end_turn"
        if m and _REVERT.search(low):
            await self._revert(m.group(0).lower(), emit, ask_permission)
            return "end_turn"
        if m and _JUDGE_WORDS.search(low):
            if await self._judge_known(m.group(0).lower(), emit, ask_permission):
                return "end_turn"
        if _STATUS.search(low) and not m:
            await self._status(emit)
            return "end_turn"
        return await self._free_chat(session_id, t, emit)

    async def _judge_known(self, cid: str, emit: Emit, ask_permission: AskPermission) -> bool:
        ch = await self._call(self._tool, "get_change", change_id=cid)
        if "error" in ch:
            await emit({"type": "text", "text": f"I don't know a change called {cid}.\n"})
            return True
        await self.judge_and_act(cid, emit, ask_permission)
        return True

    async def _judge_pending(self, emit: Emit, ask_permission: AskPermission) -> None:
        ctx = RunContext()
        res = await self.registry.dispatch("list_pending_changes", {"limit": 50}, ctx, emit)
        changes = res.get("changes", []) if "error" not in res else []
        if not changes:
            await emit({"type": "text", "text": "No pending changes.\n"})
            return
        for c in changes:
            await self.judge_and_act(c["change_id"], emit, ask_permission)

    async def _revert(self, cid: str, emit: Emit, ask_permission: AskPermission) -> None:
        ctx = RunContext()
        change = await self.registry.dispatch("get_change", {"change_id": cid}, ctx, emit)
        if "error" in change:
            await emit({"type": "text", "text": f"I don't know a change called {cid}.\n"})
            return
        verdicts = await self._call(self.backend.get_verdicts, cid)
        verdict = verdicts[-1] if verdicts else None
        if verdict is None:
            await emit({"type": "text", "text": f"{cid} has not been judged yet; judging first.\n"})
            await self.judge_and_act(cid, emit, ask_permission)
            return
        a = verdict.get("recommended_action", {})
        if a.get("type") in ("revert_hunks", "restore_file"):
            action = a
        elif change.get("hunks"):
            action = {"type": "revert_hunks", "hunk_ids": [h["hunk_id"] for h in change["hunks"]]}
        else:
            action = {"type": "restore_file"}
        await self.offer_action(change, verdict, action, emit, ask_permission)

    async def _report(self, emit: Emit) -> None:
        """/report: write the incident report (Markdown) from the audit log and say where it is."""
        def build() -> tuple[str, str]:
            from datetime import datetime, timezone
            from pathlib import Path
            from sensing import export_audit, settings
            text = export_audit.build_report()
            out = Path(settings.get()["data_dir"]) / "reports" / f"audit_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.md"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            return text, str(out)
        try:
            text, out = await self._call(build)
        except Exception as exc:  # noqa: BLE001
            await emit({"type": "text", "text": f"⚠️ Report failed: {exc}\n"})
            return
        await emit({"type": "text", "text": f"📄 Incident report written to `{out}` ({len(text.splitlines())} lines).\n"})

    async def _status(self, emit: Emit) -> None:
        ctx = RunContext()
        s = await self.registry.dispatch("get_status", {}, ctx, emit)
        if "error" in s:
            await emit({"type": "text", "text": f"⚠️ Status unavailable: {s['error']}\n"})
            return
        await emit({"type": "text", "text": (
            f"**Status:** {s.get('pending', 0)} pending, {s.get('judged', 0)} judged, {s.get('reverted', 0)} reverted; "
            f"watching {s.get('watched_files', '?')} files; last change: {s.get('last_change_at') or 'none'}; "
            f"watcher {'alive' if s.get('watcher_alive') else 'NOT running'}.\n")})

    async def _free_chat(self, session_id: str, text: str, emit: Emit) -> str:
        hist = self._history.setdefault(session_id, [])
        messages = [{"role": "system", "content": prompts.CHAT_SYSTEM}, *hist[-8:], {"role": "user", "content": text}]
        tools = self.registry.ollama_tools(include_submit=False)
        ctx = RunContext()
        last, answer = None, ""
        for step in range(1, int(self.config.get("max_agent_steps", 8)) + 1):
            try:
                resp = await self.llm.chat(messages, tools)
            except LLMUnavailable as exc:
                log.warning("LLM unavailable: %s", exc)
                await emit({"type": "text", "text": "⚠️ Local model unavailable — showing raw detections.\n"})
                await self._status(emit)
                return "end_turn"
            self.registry.audit("llm_called", {"model": resp.model, "step": step,
                                               "latency_ms": int(resp.latency * 1000),
                                               "prompt_tokens": resp.prompt_eval_count,
                                               "completion_tokens": resp.eval_count})
            if not resp.tool_calls:
                answer = resp.content or "(no answer)"
                await emit({"type": "text", "text": answer + "\n"})
                break
            messages.append({"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": c["name"], "arguments": c["arguments"]}} for c in resp.tool_calls]})
            repeated = False
            for c in resp.tool_calls:
                key = (c["name"], json.dumps(c["arguments"], sort_keys=True, default=str))
                if key == last:
                    repeated = True
                    messages.append({"role": "tool", "tool_name": c["name"],
                                     "content": json.dumps({"error": "repeated identical call; answer now"})})
                    continue
                last = key
                result = await self.registry.dispatch(c["name"], c["arguments"], ctx, emit)
                messages.append({"role": "tool", "tool_name": c["name"],
                                 "content": json.dumps(truncate_for_llm(result), ensure_ascii=False, default=str)})
            if repeated:
                messages.append({"role": "user", "content": "Answer now using the results you already have."})
        else:
            await emit({"type": "text", "text": "Stopped: too many tool steps without an answer.\n"})
            return "max_turn_requests"
        hist += [{"role": "user", "content": text}, {"role": "assistant", "content": answer}]
        return "end_turn"

    # ------------------------------------------------------------------------ watch
    async def watch(self, session_id: str, emit: Emit, ask_permission: AskPermission,
                    cancelled: asyncio.Event) -> str:
        try:
            if not await self.llm.warmup():
                await emit({"type": "text", "text": (
                    "ℹ️ Local LLM not running: clear-cut changes are still decided by the trained classifier "
                    "(template explanations); uncertain ones are marked REVIEW.\n")})
            reset = getattr(self.backend, "reset_processing", None)
            if reset:
                try:
                    n = await self._call(reset)
                    if n:
                        log.info("reset %s processing change(s) to pending", n)
                except Exception as exc:  # noqa: BLE001
                    log.warning("reset_processing failed: %s", exc)
            await emit({"type": "text", "text": "👁 Watch mode started — polling for changes.\n"})
            last_hb = time.monotonic()
            last_pending = None                 # heartbeat only when the pending count differs from the last one seen
            try:
                last_pending = (await self._call(self._tool, "get_status")).get("pending", 0)
            except Exception:  # noqa: BLE001
                pass
            while not cancelled.is_set():
                busy = False
                try:
                    # One change at a time: list_pending_changes hands out encrypted files first,
                    # so a ransomware hit never waits behind a batch of slow verdicts.
                    res = await self._call(self._tool, "list_pending_changes", limit=1)
                    for c in res.get("changes", []):
                        if cancelled.is_set():
                            break
                        busy = True
                        await self.judge_and_act(c["change_id"], emit, ask_permission)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - keep watching
                    log.exception("watch iteration failed")
                    await emit({"type": "text", "text": f"⚠️ Watch error: {exc}\n"})
                if time.monotonic() - last_hb >= self.heartbeat_seconds:
                    last_hb = time.monotonic()
                    st = await self._call(self._tool, "get_status")
                    pending = st.get("pending", 0)
                    if pending != last_pending:
                        last_pending = pending
                        await emit({"type": "text", "text": f"👁 watching — {pending} pending\n"})
                if busy:
                    continue  # more may be waiting: ask again at once
                try:
                    await asyncio.wait_for(cancelled.wait(), timeout=self.poll_seconds)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            log.info("watch cancelled")
        return "cancelled"
