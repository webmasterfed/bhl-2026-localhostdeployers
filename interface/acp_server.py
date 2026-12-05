"""ACP server: the four messages Air sends us, and our answers.

Flow of one chat turn:
  Air --session/prompt--> handle_prompt() --> brain.handle_prompt(...)
  brain calls emit(event)  --> we send Air a session/update notification
  brain returns "end_turn" --> we answer the session/prompt request
"""
import asyncio
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Dict, Optional

from interface.jsonrpc import INVALID_PARAMS, Connection, RpcError

log = logging.getLogger("acp")

PROTOCOL_VERSION = 1


def load_config() -> dict:
    """Use P2's shared loader when it exists, otherwise read config.json."""
    try:
        from contracts.config import load_config as shared_loader
        return shared_loader()
    except ImportError:
        path = Path("config.json")
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def make_brain(config: dict):
    """AGENT_BRAIN=echo|mock|real chooses which brain answers."""
    kind = os.environ.get("AGENT_BRAIN", "echo")
    if kind == "real":
        from brain.api import Brain
        return Brain(config)
    from interface.echo_brain import EchoBrain
    return EchoBrain(config)


class Session:
    """One chat tab in Air."""

    def __init__(self, session_id: str, cwd: str):
        self.id = session_id
        self.cwd = cwd
        self.cancelled = asyncio.Event()
        self.task: Optional[asyncio.Task] = None


class AcpAgent:
    def __init__(self, conn: Connection, brain):
        self.conn = conn
        self.brain = brain
        self.sessions: Dict[str, Session] = {}
        conn.on("initialize", self.initialize)
        conn.on("session/new", self.new_session)
        conn.on("session/prompt", self.prompt)
        conn.on("session/cancel", self.cancel)

    # 1) Handshake: tell Air which protocol version and features we support.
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
        return {"sessionId": session.id}

    # 3) The operator sent a message. We answer only when the turn is over.
    async def prompt(self, params: dict) -> dict:
        session = self._get_session(params)
        text = "".join(b.get("text", "") for b in params.get("prompt", []) if b.get("type") == "text")
        log.info("prompt in %s: %r", session.id, text[:200])

        session.cancelled = asyncio.Event()

        async def emit(event: dict) -> None:
            await self._emit(session, event)

        async def ask_permission(request: dict) -> str:
            log.warning("permission requested but gate not built yet (Part 7): rejecting")
            return "rejected"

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
            await emit({"type": "text", "text": f"\n⚠️ Agent error: {e}\n"})
            stop_reason = "end_turn"
        finally:
            session.task = None
        if session.cancelled.is_set():
            stop_reason = "cancelled"
        log.info("turn finished in %s: %s", session.id, stop_reason)
        return {"stopReason": stop_reason}

    # 4) The operator pressed Stop. This is a notification: no answer is sent.
    async def cancel(self, params: dict) -> None:
        session = self.sessions.get(params.get("sessionId", ""))
        if session is None:
            return
        log.info("cancel requested in %s", session.id)
        session.cancelled.set()
        task = session.task
        if task is None:
            return
        # Give the brain a moment to stop by itself (watch mode checks the
        # event), then force it.
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=2)
        except Exception:
            task.cancel()

    # ---------- helpers ----------
    def _get_session(self, params: dict) -> Session:
        session = self.sessions.get(params.get("sessionId", ""))
        if session is None:
            raise RpcError(INVALID_PARAMS, f"unknown session: {params.get('sessionId')}")
        return session

    async def _emit(self, session: Session, event: dict) -> None:
        """Turn one brain event into a session/update for Air. (Part 6 adds the other event types.)"""
        if event.get("type") == "text":
            update = {"sessionUpdate": "agent_message_chunk",
                      "content": {"type": "text", "text": event.get("text", "")}}
        else:
            log.debug("event type %s not mapped yet", event.get("type"))
            return
        await self.conn.notify("session/update", {"sessionId": session.id, "update": update})


async def main(reader, writer) -> None:
    config = load_config()
    conn = Connection(reader, writer)
    AcpAgent(conn, make_brain(config))
    log.info("ACP server ready (protocol v%d)", PROTOCOL_VERSION)
    await conn.serve_forever()
