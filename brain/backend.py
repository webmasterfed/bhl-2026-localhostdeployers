"""Resolve real sensing/knowledge modules, falling back to in-memory stubs (AGENT_TOOLS=fake|real)."""
from __future__ import annotations

import logging
import os
from types import SimpleNamespace

from brain import _stubs, fake_tools

log = logging.getLogger("brain.backend")


def load_backend(mode: str | None = None) -> SimpleNamespace:
    mode = (mode or os.environ.get("AGENT_TOOLS") or "real").lower()
    b = SimpleNamespace(
        mode=mode, audit=_stubs.audit, save_verdict=_stubs.save_verdict, get_verdicts=_stubs.get_verdicts,
        set_change_status=_stubs.set_change_status, reset_processing=_stubs.reset_processing,
        preview=_stubs.preview, revert_hunks=_stubs.revert_hunks, restore_file=_stubs.restore_file,
        accept_change=_stubs.accept_change, list_changes=_stubs.list_changes, sensing_tools=fake_tools.SENSING_TOOLS,
        knowledge_tools=fake_tools.KNOWLEDGE_TOOLS, real_parts=[], actions_self_audit=False,
    )
    if mode != "real":
        return b

    def attempt(label, fn):
        try:
            fn()
            b.real_parts.append(label)
        except Exception as exc:  # noqa: BLE001 - module missing or broken -> keep stub
            log.warning("real %s unavailable (%s: %s) - using stubs", label, type(exc).__name__, exc)

    def _db():
        from sensing import db  # type: ignore
        b.audit, b.save_verdict, b.get_verdicts, b.set_change_status = (
            db.audit, db.save_verdict, db.get_verdicts, db.set_change_status)
        b.list_changes = lambda limit=500: db.list_changes(None, limit, newest_first=True)
        if hasattr(db, "reset_processing"):
            b.reset_processing = db.reset_processing
        else:                              # P2 has no such helper: build it from list_changes + set_change_status
            def reset_processing() -> int:
                stuck = db.list_changes("processing", 500)
                for c in stuck:
                    db.set_change_status(c["change_id"], "pending")
                return len(stuck)
            b.reset_processing = reset_processing

    def _actions():
        from sensing import actions  # type: ignore
        b.preview, b.revert_hunks, b.restore_file, b.accept_change = (
            actions.preview, actions.revert_hunks, actions.restore_file, actions.accept_change)
        b.actions_self_audit = True      # P2's actions write their own audit rows and set the change status

    def _sensing():
        from sensing.tools import TOOLS  # type: ignore
        b.sensing_tools = list(TOOLS)

    def _knowledge():
        from knowledge.tools import TOOLS  # type: ignore
        b.knowledge_tools = list(TOOLS)

    attempt("sensing.db", _db)
    attempt("sensing.actions", _actions)
    attempt("sensing.tools", _sensing)
    attempt("knowledge.tools", _knowledge)
    return b
