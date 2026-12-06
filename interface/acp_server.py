"""ACP server: the messages Air sends us, and how we answer.

Flow of one chat turn:
  Air --session/prompt--> prompt() --> brain.handle_prompt(...) or brain.watch(...)
  brain calls emit(event)          --> we send Air a session/update notification
  brain calls ask_permission(req)  --> we send Air session/request_permission and wait
  brain returns "end_turn"         --> we answer the session/prompt request
"""
import asyncio
import difflib
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Dict, Optional

from interface.audit import audit
from interface.jsonrpc import INVALID_PARAMS, Connection, RpcError
from interface.render import render_alert, render_verdict

log = logging.getLogger("acp")

PROTOCOL_VERSION = 1
PERMISSION_TIMEOUT_S = 600  # unanswered approval counts as "rejected"
# Air answers "Reject" (kind reject_once) and then cancels the whole turn, which would end
# /watch. "Keep as is" is an allow-kind option, so Air lets the turn go on; we treat it as
# a rejection: nothing is changed.
PERMISSION_OPTIONS = [
    {"optionId": "approve", "name": "Approve", "kind": "allow_once"},
    {"optionId": "keep", "name": "Keep as is (keep watching)", "kind": "allow_once"},
    {"optionId": "reject", "name": "Reject and stop", "kind": "reject_once"},
]


COMMANDS = [
    {"name": "watch", "description": "Watch the protected folder and judge every change (Stop to end)"},
    {"name": "status", "description": "Pending / judged / reverted counts and watcher state"},
    {"name": "report", "description": "Incident report built from the audit log"},
]


def load_config() -> dict:
    """Use P2's shared loader when it exists, otherwise read config.json."""
    try:
        from contracts.config import load_config as shared_loader
        return shared_loader()
    except ImportError:
        path = Path("config.json")
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def make_brain(config: dict):
    """AGENT_BRAIN=real (default) | mock (recorded demo) | echo. Mock only when explicitly requested."""
    kind = os.environ.get("AGENT_BRAIN", "real")
    log.info("using %s brain", kind)
    if kind == "real":
        from brain.api import Brain
        return Brain(config)
    if kind == "echo":
        from interface.echo_brain import EchoBrain
        return EchoBrain(config)
    from interface.mock_brain import MockBrain
    return MockBrain(config)


class Session:
    """One chat tab in Air."""

    def __init__(self, session_id: str, cwd: str):
        self.id = session_id
        self.cwd = cwd
        self.cancelled = asyncio.Event()
        self.task: Optional[asyncio.Task] = None
        self.turn = 0                    # makes tool-call ids unique per turn
        self.pending_verdict: Optional[dict] = None


class AcpAgent:
    def __init__(self, conn: Connection, brain, config: dict):
        self.conn = conn
        self.brain = brain
        self.protected_dir = Path(config.get("protected_dir", "demo/protected")).resolve()
        self.diff_style = os.environ.get("ACP_DIFF_STYLE", "diff")  # "diff" or "text"
        self.sessions: Dict[str, Session] = {}
        conn.on("initialize", self.initialize)
        conn.on("session/new", self.new_session)
        conn.on("session/prompt", self.prompt)
        conn.on("session/cancel", self.cancel)

    # ------------------------------------------------------------------
    # 1) Handshake: protocol version and what we support.
    async def initialize(self, params: dict) -> dict:
        log.info("initialize from client: %s", params.get("clientInfo") or params.get("clientCapabilities"))
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "agentCapabilities": {
                "loadSession": False,
                "promptCapabilities": {"image": False, "audio": False, "embeddedContext": False},
            },
            "authMethods": [],
        }

    # 2) A new chat was opened.
    async def new_session(self, params: dict) -> dict:
        session = Session(f"sess_{uuid.uuid4().hex[:12]}", params.get("cwd", ""))
        self.sessions[session.id] = session
        log.info("new session %s (cwd=%s)", session.id, session.cwd)
        # Air only accepts the command list after it has the session id: send it right after the answer.
        asyncio.get_running_loop().call_later(0.2, lambda: asyncio.ensure_future(self._send_commands(session)))
        return {"sessionId": session.id}

    async def _send_commands(self, session: Session) -> None:
        try:
            await self._update(session, {"sessionUpdate": "available_commands_update",
                                         "availableCommands": COMMANDS})
        except Exception as exc:  # noqa: BLE001
            log.warning("available_commands_update failed: %s", exc)

    # 3) The operator sent a message. We answer only when the turn is over.
    async def prompt(self, params: dict) -> dict:
        session = self._get_session(params)
        text = "".join(b.get("text", "") for b in params.get("prompt", []) if b.get("type") == "text")
        log.info("prompt in %s: %r", session.id, text[:200])
        session.cancelled = asyncio.Event()
        session.turn += 1

        async def emit(event: dict) -> None:
            await self._emit(session, event)

        async def ask_permission(request: dict) -> str:
            return await self._ask_permission(session, request)

        if text.strip().startswith("/watch"):
            coro = self.brain.watch(session.id, emit, ask_permission, session.cancelled)
        else:
            coro = self.brain.handle_prompt(session.id, text, emit, ask_permission)

        session.task = asyncio.ensure_future(coro)
        try:
            stop_reason = await session.task
        except asyncio.CancelledError:
            stop_reason = "cancelled"
        except Exception as e:
            log.exception("brain crashed")
            await self._flush_verdict(session)
            await self._send_text(session, f"\n⚠️ Agent error: {e}\n")
            stop_reason = "end_turn"
        finally:
            session.task = None
        await self._flush_verdict(session)
        if session.cancelled.is_set():
            stop_reason = "cancelled"
        log.info("turn finished in %s: %s", session.id, stop_reason)
        return {"stopReason": stop_reason}

    # 4) The operator pressed Stop. A notification: no answer is sent.
    async def cancel(self, params: dict) -> None:
        session = self.sessions.get(params.get("sessionId", ""))
        if session is None:
            return
        log.info("cancel requested in %s", session.id)
        session.cancelled.set()
        task = session.task
        if task is None:
            return
        # Let the brain stop by itself (watch mode checks the flag), then force it.
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=2)
        except Exception:
            task.cancel()

    # ------------------------------------------------------------------
    # Brain events -> session/update  (P1 plan, Step 4)
    async def _emit(self, session: Session, event: dict) -> None:
        kind = event.get("type")

        # A verdict is held back for a moment: the alert that follows it
        # carries the file path, so the card can show "DANGEROUS — ssh/authorized_keys".
        if kind == "verdict":
            await self._flush_verdict(session)
            session.pending_verdict = event.get("verdict") or {}
            return
        if kind == "alert":
            v = session.pending_verdict
            session.pending_verdict = None
            path = (event.get("title") or "").partition(": ")[2] or None
            if v is not None and v.get("verdict_id") == event.get("verdict_id"):
                await self._send_text(session, render_verdict(v, path))
            else:
                await self._flush_verdict(session, v)
                await self._send_text(session, render_alert(event.get("level"), event.get("title")))
            return
        if kind == "plan":
            await self._send_plan(session, event.get("entries") or [])
            return
        await self._flush_verdict(session)

        if kind == "text":
            await self._send_text(session, event.get("text", ""))
        elif kind == "tool_start":
            await self._update(session, {
                "sessionUpdate": "tool_call",
                "toolCallId": self._tool_id(session, event.get("id")),
                "title": event.get("title") or event.get("tool", "tool"),
                "kind": event.get("kind", "other"),
                "status": "in_progress",
                "rawInput": {"tool": event.get("tool")},
            })
        elif kind == "tool_end":
            update = {
                "sessionUpdate": "tool_call_update",
                "toolCallId": self._tool_id(session, event.get("id")),
                "status": event.get("status", "completed"),
            }
            if event.get("summary"):
                update["content"] = [_text_content(event["summary"])]
            await self._update(session, update)
        else:
            log.warning("unknown brain event type: %s", kind)

    async def _send_plan(self, session: Session, entries: list) -> None:
        """ACP `plan` update: the live step list. Best effort: never breaks the turn."""
        try:
            await self._update(session, {"sessionUpdate": "plan", "entries": [
                {"content": e.get("content", ""), "priority": "medium", "status": e.get("status", "pending")}
                for e in entries]})
        except Exception as exc:  # noqa: BLE001
            log.warning("plan update failed: %s", exc)

    async def _flush_verdict(self, session: Session, verdict: dict = None) -> None:
        v = verdict if verdict is not None else session.pending_verdict
        if verdict is None:
            session.pending_verdict = None
        if v:
            await self._send_text(session, render_verdict(v))

    # ------------------------------------------------------------------
    # Permission gate (P1 plan, Step 6)
    async def _ask_permission(self, session: Session, req: dict) -> str:
        await self._flush_verdict(session)
        request_id = req.get("request_id", "perm")
        action = req.get("action", {})
        call_id = self._tool_id(session, request_id)
        abs_path = str(self.protected_dir / req.get("path", ""))

        content = []
        if self.diff_style == "text":
            content.append(_text_content(_unified_diff(req)))
        else:
            content.append({"type": "diff", "path": abs_path,
                            "oldText": req.get("old_text"), "newText": req.get("new_text", "")})
        if req.get("explanation"):
            content.append(_text_content(req["explanation"]))

        tool_call = {
            "toolCallId": call_id,
            "title": req.get("title", "Apply change"),
            "kind": "edit" if action.get("type") in ("revert_hunks", "restore_file") else "other",
            "status": "pending",
            "content": content,
            "locations": [{"path": abs_path}],
        }
        # Show the proposed change in the chat, then ask.
        await self._update(session, {"sessionUpdate": "tool_call", **tool_call})
        # The real brain logs permissions itself (with the change_id); log them here only for
        # brains that do not, so every request and answer is in the audit log exactly once.
        own_audit = not getattr(self.brain, "audits_permissions", False)
        if own_audit:
            audit("agent", "permission_requested", {"request_id": request_id, "action": action})

        answer = "rejected"
        kept = False  # "Keep as is": rejected, but the turn (and /watch) goes on
        ask = asyncio.ensure_future(self.conn.request("session/request_permission", {
            "sessionId": session.id,
            "toolCall": tool_call,
            "options": PERMISSION_OPTIONS,
        }))
        stop = asyncio.ensure_future(session.cancelled.wait())
        try:
            done, _ = await asyncio.wait({ask, stop}, timeout=PERMISSION_TIMEOUT_S,
                                         return_when=asyncio.FIRST_COMPLETED)
            if ask in done and not ask.exception():
                outcome = (ask.result() or {}).get("outcome", {})
                if outcome.get("outcome") == "selected" and outcome.get("optionId") == "approve":
                    answer = "approved"
                elif outcome.get("outcome") == "selected" and outcome.get("optionId") == "keep":
                    kept = True
            elif ask in done:
                log.warning("permission request failed: %s", ask.exception())
        finally:
            stop.cancel()
            if not ask.done():
                ask.cancel()  # Stop pressed or timeout: counts as rejected

        log.info("permission %s -> %s", request_id, answer)
        if own_audit:
            audit("operator", "permission_answered", {"request_id": request_id, "action": action, "answer": answer})
        await self._update(session, {
            "sessionUpdate": "tool_call_update",
            "toolCallId": call_id,
            "status": "completed" if answer == "approved" or kept else "failed",
            "content": content + [_text_content("✅ Approved by operator" if answer == "approved"
                                                else "↩️ Kept as is — nothing was changed" if kept
                                                else "⛔ Rejected — nothing was changed")],
        })
        return answer

    # ------------------------------------------------------------------
    def _get_session(self, params: dict) -> Session:
        session = self.sessions.get(params.get("sessionId", ""))
        if session is None:
            raise RpcError(INVALID_PARAMS, f"unknown session: {params.get('sessionId')}")
        return session

    @staticmethod
    def _tool_id(session: Session, raw_id) -> str:
        return f"{session.turn}_{raw_id}"

    async def _send_text(self, session: Session, text: str) -> None:
        # Air concatenates consecutive text chunks, renders Markdown (a single newline is only a soft
        # break) and strips the trailing newlines of a chunk. So the separator goes at the START:
        # every brain event (heartbeat, result, verdict card) begins as its own paragraph.
        text = "\n\n" + text.strip("\n") if text.strip() else ""
        if text:
            await self._update(session, {"sessionUpdate": "agent_message_chunk",
                                         "content": {"type": "text", "text": text}})

    async def _update(self, session: Session, update: dict) -> None:
        await self.conn.notify("session/update", {"sessionId": session.id, "update": update})


def _text_content(text: str) -> dict:
    return {"type": "content", "content": {"type": "text", "text": text}}


def _unified_diff(req: dict) -> str:
    """Fallback if Air does not render `diff` content: a plain-text diff."""
    path = req.get("path", "file")
    lines = difflib.unified_diff((req.get("old_text") or "").splitlines(keepends=True),
                                 (req.get("new_text") or "").splitlines(keepends=True),
                                 fromfile=f"{path} (now)", tofile=f"{path} (after)")
    return "```diff\n" + "".join(lines) + "```"


async def main(reader, writer) -> None:
    config = load_config()
    conn = Connection(reader, writer)
    AcpAgent(conn, make_brain(config), config)
    log.info("ACP server ready (protocol v%d)", PROTOCOL_VERSION)
    await conn.serve_forever()
