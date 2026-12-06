"""In-memory stand-ins for sensing.db and sensing.actions (used when AGENT_TOOLS=fake or import fails)."""
from __future__ import annotations

import logging
from typing import Any

from brain import fake_tools

log = logging.getLogger("brain.stubs")

AUDIT: list[dict] = []
VERDICTS: dict[str, dict] = {}
ACTION_LOG: list[dict] = []
_counter = {"vrd": 4}


def reset() -> None:
    AUDIT.clear(); VERDICTS.clear(); ACTION_LOG.clear(); _counter["vrd"] = 4


# ---- sensing.db ---------------------------------------------------------
def audit(actor: str, action: str, details: dict) -> None:
    AUDIT.append({"actor": actor, "action": action, "details": details})
    log.debug("audit %s %s %s", actor, action, details)


def save_verdict(v: dict) -> str:
    vid = v.get("verdict_id")
    if not vid:
        _counter["vrd"] += 1
        vid = f"vrd_{_counter['vrd']}"
        v["verdict_id"] = vid
    VERDICTS[vid] = v
    return vid


def get_verdicts(change_id: str) -> list[dict]:
    return [v for v in VERDICTS.values() if v["change_id"] == change_id]


def set_change_status(change_id: str, status: str) -> None:
    c = fake_tools.WORLD.changes.get(change_id)
    if c:
        c["status"] = status


def list_changes(limit: int = 500) -> list[dict]:
    return [dict(c) for c in list(fake_tools.WORLD.changes.values())[-int(limit):]]


def reset_processing() -> int:
    n = 0
    for c in fake_tools.WORLD.changes.values():
        if c["status"] == "processing":
            c["status"] = "pending"; n += 1
    return n


# ---- sensing.actions ----------------------------------------------------
def _now_after(change: dict, revert: set[int] | None, all_hunks: bool = False) -> tuple[str, str]:
    old, new = [], []
    for h in change.get("hunks") or []:
        rev = all_hunks or (revert is not None and h["hunk_id"] in revert)
        for ln in h["lines"]:
            if ln["op"] in (" ", "+"):
                old.append(ln["text"])
            if ln["op"] == " " or (ln["op"] == "+" and not rev) or (ln["op"] == "-" and rev):
                new.append(ln["text"])
    return "\n".join(old) + "\n", "\n".join(new) + "\n"


def preview(change_id: str, action: dict) -> dict:
    c = fake_tools.WORLD.changes.get(change_id)
    if not c:
        return {"error": f"unknown change_id {change_id!r}"}
    t = action.get("type")
    if t == "revert_hunks":
        old, new = _now_after(c, set(action.get("hunk_ids") or []))
    elif t == "restore_file":
        old, new = _now_after(c, None, all_hunks=True)
        if not c.get("hunks"):
            old, new = "(binary / encrypted content)\n", "(restored from backup %s)\n" % c.get("backup_id")
    else:
        old, new = _now_after(c, None)
        new = old
    return {"path": c["path"], "old_text": old, "new_text": new}


def revert_hunks(change_id: str, hunk_ids: list[int]) -> dict:
    ACTION_LOG.append({"action": "revert_hunks", "change_id": change_id, "hunk_ids": list(hunk_ids)})
    c = fake_tools.WORLD.changes.get(change_id)
    if not c:
        return {"ok": False, "path": None, "new_sha256": None, "reverted_hunks": [], "error": "unknown change"}
    c["status"] = "reverted"
    return {"ok": True, "path": c["path"], "new_sha256": "e" * 64, "reverted_hunks": list(hunk_ids), "error": None}


def restore_file(change_id: str) -> dict:
    ACTION_LOG.append({"action": "restore_file", "change_id": change_id})
    c = fake_tools.WORLD.changes.get(change_id)
    if not c:
        return {"ok": False, "path": None, "restored_from": None, "new_sha256": None, "error": "unknown change"}
    c["status"] = "reverted"
    return {"ok": True, "path": c["path"], "restored_from": c.get("backup_id"), "new_sha256": "f" * 64, "error": None}


def accept_change(change_id: str) -> dict:
    ACTION_LOG.append({"action": "accept_change", "change_id": change_id})
    c = fake_tools.WORLD.changes.get(change_id)
    if c:
        c["status"] = "accepted"
    return {"ok": c is not None, "new_backup_id": "bkp_99"}
