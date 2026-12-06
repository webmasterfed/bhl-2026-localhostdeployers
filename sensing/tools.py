"""LLM tools owned by P2 (CONTRACTS §7). Read-only except list_pending_changes,
which marks the returned changes 'processing'.

    from sensing.tools import TOOLS
    TOOLS: list[{"name", "description", "parameters", "fn"}]

Every fn takes keyword arguments, ignores unknown ones, and returns a JSON-safe
dict. On failure it returns {"error": "..."}; it never raises.
"""
from __future__ import annotations

import functools
import logging

from sensing import baseline, db
from sensing.util import normalize_rel

log = logging.getLogger(__name__)


def _safe(fn):
    @functools.wraps(fn)
    def wrapper(**kwargs):
        try:
            return fn(**kwargs)
        except TypeError as e:
            return {"error": f"bad arguments for {fn.__name__}: {e}"}
        except Exception as e:
            log.exception("tool %s failed", fn.__name__)
            return {"error": f"{fn.__name__} failed: {e}"}
    return wrapper


def _int(value, default: int, lo: int, hi: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _change_id(value) -> str:
    """Accept 'chg_12', '12' or 12 (small models drop the prefix)."""
    s = str(value).strip()
    return s if s.startswith("chg_") else f"chg_{s}"


@_safe
def list_pending_changes(limit: int = 10, **_ignored) -> dict:
    return {"changes": db.claim_pending(_int(limit, 10, 1, 50))}


@_safe
def get_change(change_id: str, **_ignored) -> dict:
    cid = _change_id(change_id)
    ev = db.get_change(cid)
    return ev if ev else {"error": f"no change with id {cid}"}


@_safe
def get_file_history(path: str, limit: int = 5, **_ignored) -> dict:
    rel = normalize_rel(path, baseline.protected_dir())
    items = db.list_changes(None, _int(limit, 5, 1, 50), path=rel, newest_first=True)
    return {"items": [{"change_id": c["change_id"], "detected_at": c["detected_at"],
                       "kind": c["kind"], "status": c["status"]} for c in items]}


@_safe
def get_status(**_ignored) -> dict:
    counts = db.status_counts()
    return {
        "watched_files": db.count_baseline(),
        "pending": counts["pending"] + counts["processing"],
        "judged": counts["judged"],
        "reverted": counts["reverted"],
        "last_change_at": db.last_change_at(),
        "watcher_alive": db.watcher_alive(),
    }


TOOLS: list[dict] = [
    {
        "name": "list_pending_changes",
        "description": "Get new file changes that nobody has reviewed yet: files that look encrypted first, "
                       "then oldest first. "
                       "Each has change_id, path, kind, entropy, looks_encrypted and diff hunks. "
                       "They are marked as being processed.",
        "parameters": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "description": "Max changes to return (default 10)."}},
            "required": [],
        },
        "fn": list_pending_changes,
    },
    {
        "name": "get_change",
        "description": "Get one detected file change by change_id (like 'chg_12'), including its diff hunks.",
        "parameters": {
            "type": "object",
            "properties": {"change_id": {"type": "string", "description": "Change id, e.g. 'chg_12'."}},
            "required": ["change_id"],
        },
        "fn": get_change,
    },
    {
        "name": "get_file_history",
        "description": "List earlier detected changes of one protected file, newest first.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path, e.g. 'ssh/authorized_keys'."},
                "limit": {"type": "integer", "description": "Max items (default 5)."},
            },
            "required": ["path"],
        },
        "fn": get_file_history,
    },
    {
        "name": "get_status",
        "description": "Watcher health and counts: watched files, pending, judged and reverted changes, "
                       "time of the last change.",
        "parameters": {"type": "object", "properties": {}, "required": []},
        "fn": get_status,
    },
]
