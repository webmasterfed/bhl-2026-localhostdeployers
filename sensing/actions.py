"""Actions on protected files (CONTRACTS §7). NOT LLM tools: the brain calls these
only after the operator approved them via session/request_permission.

    preview(change_id, action)          -> {"path", "abs_path", "old_text", "new_text"}
    revert_hunks(change_id, hunk_ids)   -> {"ok", "path", "new_sha256", "reverted_hunks", "error"}
    restore_file(change_id)             -> {"ok", "path", "restored_from", "new_sha256", "error"}
    accept_change(change_id)            -> {"ok", "path", "new_backup_id", "error"}

None of them raise. Before writing, each takes a DB backup. After writing, the
result becomes the new baseline, so the watcher does not report our own write
as a new change.
"""
from __future__ import annotations

import logging
from pathlib import Path

from sensing import baseline, db
from sensing.backup import backup_db
from sensing.diffing import count_hunks, decode_lines, revert_lines, shannon_entropy
from sensing.util import atomic_write, read_bytes_retry, remove_retry, sha256_bytes

log = logging.getLogger(__name__)


class ActionError(Exception):
    pass


def _load(change_id: str) -> tuple[dict, Path]:
    ev = db.get_change(change_id)
    if ev is None:
        raise ActionError(f"unknown change {change_id}")
    return ev, baseline.protected_dir() / ev["path"]


def _require_open(ev: dict) -> None:
    if ev["status"] in ("reverted", "accepted"):
        raise ActionError(f"change {ev['change_id']} is already {ev['status']}")


def _current(abs_path: Path) -> bytes | None:
    try:
        return read_bytes_retry(abs_path)
    except FileNotFoundError:
        return None


def _baseline_bytes(ev: dict) -> bytes:
    """Known-good content the change was diffed against (empty for a created file)."""
    if not ev.get("backup_id"):
        return b""
    try:
        return baseline.read_backup(ev["backup_id"])
    except (KeyError, ValueError, OSError) as e:
        raise ActionError(f"cannot read backup {ev['backup_id']}: {e}") from e


def _check_unchanged(ev: dict, current: bytes | None) -> None:
    """Refuse to act if the file changed again after the event was detected."""
    if ev["kind"] == "deleted":
        if current is not None:
            raise ActionError("file changed since detection (it exists again)")
    elif current is None:
        raise ActionError("file changed since detection (it was deleted)")
    elif sha256_bytes(current) != ev["new_sha256"]:
        raise ActionError("file changed since detection")


def _compute_revert(ev: dict, hunk_ids: list[int]) -> bytes | None:
    """Content after undoing `hunk_ids`; None means the file should not exist."""
    if ev["is_binary"] or ev["looks_encrypted"]:
        raise ActionError("binary or encrypted file has no hunks; use restore_file")
    current = _current(baseline.protected_dir() / ev["path"])
    _check_unchanged(ev, current)
    old_lines = decode_lines(_baseline_bytes(ev))
    cur_lines = decode_lines(current or b"")
    n = count_hunks(old_lines, cur_lines)
    bad = [h for h in hunk_ids if not 1 <= h <= n]
    if bad:
        raise ActionError(f"unknown hunk_ids {bad}; this change has hunks 1..{n}")
    if ev["kind"] == "created" and set(hunk_ids) >= set(range(1, n + 1)):
        return None  # undoing everything in a new file = the file did not exist
    return "".join(revert_lines(old_lines, cur_lines, hunk_ids)).encode("utf-8")


def _write_known_good(rel: str, abs_path: Path, data: bytes | None) -> str | None:
    """Update the baseline first, then the file, so the watcher sees a known hash."""
    if data is None:
        db.delete_baseline(rel)
        remove_retry(abs_path)
        return None
    _, sha = baseline.record_known_good(rel, data)
    atomic_write(abs_path, data)
    return sha


def _as_text(data: bytes | None) -> str:
    if not data:
        return ""
    try:
        text = data.decode("utf-8")
        if "\x00" not in text[:8192]:
            return text
    except UnicodeDecodeError:
        pass
    return f"<binary content: {len(data)} bytes, entropy {shannon_entropy(data):.2f} bits/byte>"


def _ids(hunk_ids) -> list[int]:
    if isinstance(hunk_ids, (int, str)):
        hunk_ids = [hunk_ids]
    return sorted({int(h) for h in (hunk_ids or [])})


# ---------------------------------------------------------------- public API


def preview(change_id: str, action: dict) -> dict:
    """File content now vs. after the action, for the approval diff. Writes nothing.

    action: {"type": "revert_hunks", "hunk_ids": [1]} | {"type": "restore_file"}
            | {"type": "accept"} | {"type": "ask_human"}
    """
    out = {"path": None, "abs_path": None, "old_text": "", "new_text": ""}
    try:
        ev, abs_path = _load(change_id)
        out["path"], out["abs_path"] = ev["path"], str(abs_path)
        current = _current(abs_path)
        kind = (action or {}).get("type")
        if kind == "revert_hunks":
            after = _compute_revert(ev, _ids(action.get("hunk_ids")))
        elif kind == "restore_file":
            after = _baseline_bytes(ev) if ev.get("backup_id") else None
        elif kind in ("accept", "ask_human"):
            after = current
        else:
            raise ActionError(f"unknown action type {kind!r}")
        out["old_text"], out["new_text"] = _as_text(current), _as_text(after)
    except ActionError as e:
        out["error"] = str(e)
    except Exception as e:
        log.exception("preview failed")
        out["error"] = f"unexpected error: {e}"
    return out


def revert_hunks(change_id: str, hunk_ids: list[int]) -> dict:
    """Undo selected hunks, keep the others. The result becomes the new baseline."""
    out = {"ok": False, "path": None, "new_sha256": None, "reverted_hunks": [], "error": None}
    try:
        ids = _ids(hunk_ids)
        if not ids:
            raise ActionError("no hunk_ids given")
        ev, abs_path = _load(change_id)
        out["path"] = ev["path"]
        _require_open(ev)
        new_data = _compute_revert(ev, ids)
        backup_db("before_revert", actor="agent")
        sha = _write_known_good(ev["path"], abs_path, new_data)
        db.set_change_status(change_id, "reverted")
        db.audit("agent", "hunks_reverted", {
            "change_id": change_id, "path": ev["path"], "hunk_ids": ids,
            "new_sha256": sha, "file_deleted": new_data is None,
        })
        out.update(ok=True, new_sha256=sha, reverted_hunks=ids)
    except ActionError as e:
        out["error"] = str(e)
    except Exception as e:
        log.exception("revert_hunks failed")
        out["error"] = f"unexpected error: {e}"
    return out


def restore_file(change_id: str) -> dict:
    """Put the whole known-good file back (the backup the change was diffed against).

    For a file that did not exist before (kind "created") this deletes it.
    """
    out = {"ok": False, "path": None, "restored_from": None, "new_sha256": None, "error": None}
    try:
        ev, abs_path = _load(change_id)
        out["path"] = ev["path"]
        rel = ev["path"]
        backup_id = ev.get("backup_id")
        data = _baseline_bytes(ev) if backup_id else None  # verifies the backup hash
        backup_db("before_revert", actor="agent")
        if data is None:
            db.delete_baseline(rel)
            remove_retry(abs_path)
            sha = None
        else:
            sha = sha256_bytes(data)
            db.set_baseline(rel, sha, backup_id, shannon_entropy(data))
            atomic_write(abs_path, data)
        db.set_change_status(change_id, "reverted")
        db.audit("agent", "file_restored", {
            "change_id": change_id, "path": rel, "restored_from": backup_id,
            "new_sha256": sha, "file_deleted": data is None,
        })
        out.update(ok=True, restored_from=backup_id, new_sha256=sha)
    except ActionError as e:
        out["error"] = str(e)
    except Exception as e:
        log.exception("restore_file failed")
        out["error"] = f"unexpected error: {e}"
    return out


def accept_change(change_id: str) -> dict:
    """Operator says the change is legitimate: current content becomes the new baseline."""
    out = {"ok": False, "path": None, "new_backup_id": None, "error": None}
    try:
        ev, abs_path = _load(change_id)
        out["path"] = ev["path"]
        _require_open(ev)
        current = _current(abs_path)
        _check_unchanged(ev, current)  # never bless content nobody has looked at
        backup_db("accept", actor="agent")
        new_backup_id = None
        if current is None:
            db.delete_baseline(ev["path"])
        else:
            new_backup_id, _ = baseline.record_known_good(ev["path"], current)
            db.audit("agent", "backup_created", {
                "kind": "file", "path": ev["path"], "reason": "accept", "backup_id": new_backup_id,
            })
        db.set_change_status(change_id, "accepted")
        db.audit("agent", "change_accepted", {
            "change_id": change_id, "path": ev["path"], "new_backup_id": new_backup_id,
        })
        out.update(ok=True, new_backup_id=new_backup_id)
    except ActionError as e:
        out["error"] = str(e)
    except Exception as e:
        log.exception("accept_change failed")
        out["error"] = f"unexpected error: {e}"
    return out
