"""SQLite storage shared by the watcher (process A) and the agent (process B).

Schema = CONTRACTS §9 plus a tiny `meta` table (id counters, watcher heartbeat).
Other packages call these helpers, never raw SQL. WAL mode lets both processes
read and write at the same time.

Public helpers (names fixed by the P2 plan):
    save_change, get_change, list_changes, set_change_status,
    save_verdict, get_verdicts, audit, heartbeat, watcher_alive
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from sensing import settings
from sensing.util import now_iso, parse_iso

log = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS backups   (backup_id TEXT PRIMARY KEY, path TEXT, sha256 TEXT, stored_path TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS baseline  (path TEXT PRIMARY KEY, sha256 TEXT, backup_id TEXT, entropy REAL, updated_at TEXT);
CREATE TABLE IF NOT EXISTS changes   (change_id TEXT PRIMARY KEY, path TEXT, kind TEXT, detected_at TEXT, status TEXT,
                                      event_json TEXT);
CREATE TABLE IF NOT EXISTS verdicts  (verdict_id TEXT PRIMARY KEY, change_id TEXT, verdict TEXT, created_at TEXT,
                                      verdict_json TEXT);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, details_json TEXT);
CREATE TABLE IF NOT EXISTS meta      (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_changes_path   ON changes(path);
CREATE INDEX IF NOT EXISTS idx_changes_status ON changes(status);
CREATE INDEX IF NOT EXISTS idx_verdicts_change ON verdicts(change_id);
"""

CHANGE_STATUSES = ("pending", "processing", "judged", "reverted", "accepted")
OPEN_STATUSES = ("pending", "processing", "judged")
ACTORS = ("watcher", "agent", "operator")
AUDIT_ACTIONS = (
    "change_detected", "llm_called", "tool_called", "verdict_saved",
    "permission_requested", "permission_answered", "hunks_reverted",
    "file_restored", "change_accepted", "backup_created",
)
HEARTBEAT_MAX_AGE_S = 15

# Numeric order for ids like chg_12 (text order would put chg_10 before chg_9).
_CHG_ORDER = "CAST(substr(change_id, 5) AS INTEGER)"

_local = threading.local()
_registry_lock = threading.Lock()
_registry: list[sqlite3.Connection] = []


# ---------------------------------------------------------------- connection

def db_path() -> Path:
    return Path(settings.get()["db_path"])


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    """New connection: WAL, busy_timeout=5000, tables created if missing."""
    p = Path(path) if path else db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=5.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    return conn


def _conn() -> sqlite3.Connection:
    """One cached connection per thread (the agent may call tools from worker threads)."""
    want = str(db_path())
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "path", None) != want:
        conn = connect(want)
        _local.conn, _local.path = conn, want
        with _registry_lock:
            _registry.append(conn)
    return conn


def close_all() -> None:
    """Close every cached connection (used when the config changes, e.g. in tests)."""
    with _registry_lock:
        for c in _registry:
            try:
                c.close()
            except Exception:
                pass
        _registry.clear()
    _local.__dict__.clear()


@contextmanager
def _tx() -> Iterator[sqlite3.Connection]:
    """Write transaction that takes the lock up front, so two processes never interleave."""
    c = _conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        c.execute("ROLLBACK")
        raise


def _next_id(c: sqlite3.Connection, prefix: str) -> str:
    """Next id like chg_13. Call inside _tx()."""
    key = f"seq_{prefix}"
    c.execute("INSERT OR IGNORE INTO meta(key, value) VALUES (?, '0')", (key,))
    c.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = ?", (key,))
    n = int(c.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()[0])
    return f"{prefix}_{n}"


def _get_meta(key: str) -> str | None:
    row = _conn().execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def _set_meta(key: str, value: str | None) -> None:
    if value is None:
        _conn().execute("DELETE FROM meta WHERE key = ?", (key,))
    else:
        _conn().execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))


# ---------------------------------------------------------------- changes (§3)

def _row_to_event(row: sqlite3.Row) -> dict:
    ev = json.loads(row["event_json"])
    ev["change_id"] = row["change_id"]
    ev["status"] = row["status"]  # the column is the truth; event_json may hold an old status
    return ev


def save_change(event: dict) -> str:
    """Insert a change event (§3). Assigns and returns its change_id (chg_<n>)."""
    with _tx() as c:
        cid = _next_id(c, "chg")
        ev = {**event, "change_id": cid}
        ev.setdefault("status", "pending")
        ev.setdefault("detected_at", now_iso())
        c.execute(
            "INSERT INTO changes(change_id, path, kind, detected_at, status, event_json) VALUES (?,?,?,?,?,?)",
            (cid, ev["path"], ev["kind"], ev["detected_at"], ev["status"], json.dumps(ev, ensure_ascii=False)),
        )
    return cid


def update_pending_change(change_id: str, event: dict) -> bool:
    """Replace the event of a change that is still 'pending' (file edited again before judging).

    Returns False if the change was already picked up (status no longer pending);
    the caller then saves a new change instead.
    """
    ev = {**event, "change_id": change_id, "status": "pending"}
    with _tx() as c:
        cur = c.execute(
            "UPDATE changes SET kind = ?, detected_at = ?, event_json = ? WHERE change_id = ? AND status = 'pending'",
            (ev["kind"], ev["detected_at"], json.dumps(ev, ensure_ascii=False), change_id),
        )
        return cur.rowcount == 1


def get_change(change_id: str) -> dict | None:
    row = _conn().execute("SELECT * FROM changes WHERE change_id = ?", (change_id,)).fetchone()
    return _row_to_event(row) if row else None


def list_changes(status: str | None = None, limit: int = 50, *, path: str | None = None,
                 newest_first: bool = False) -> list[dict]:
    """Changes filtered by status and/or path, oldest first unless newest_first."""
    where, args = [], []
    if status:
        where.append("status = ?")
        args.append(status)
    if path:
        where.append("path = ?")
        args.append(path)
    sql = "SELECT * FROM changes"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += f" ORDER BY {_CHG_ORDER} {'DESC' if newest_first else 'ASC'} LIMIT ?"
    args.append(int(limit))
    return [_row_to_event(r) for r in _conn().execute(sql, args).fetchall()]


def claim_pending(limit: int = 10) -> list[dict]:
    """Atomically take up to `limit` pending changes and mark them 'processing'.

    Changes that look encrypted come first: they are judged without the model,
    so their restore must not wait behind slow verdicts. The rest follow oldest first.
    """
    with _tx() as c:
        rows = c.execute(f"SELECT * FROM changes WHERE status = 'pending' ORDER BY {_CHG_ORDER}").fetchall()
        events = [_row_to_event(r) for r in rows]
        events.sort(key=lambda ev: not ev.get("looks_encrypted"))  # stable: oldest first within each group
        picked = events[: max(0, int(limit))]
        for ev in picked:
            c.execute("UPDATE changes SET status = 'processing' WHERE change_id = ?", (ev["change_id"],))
    for ev in picked:
        ev["status"] = "processing"
    return picked


def reset_processing() -> int:
    """Put changes stuck in 'processing' back to 'pending'. Returns how many.

    The brain calls this when watch mode starts, so a brain that crashed or
    restarted mid-judgement does not leave changes unjudged forever.
    """
    return _conn().execute("UPDATE changes SET status = 'pending' WHERE status = 'processing'").rowcount


def set_change_status(change_id: str, status: str) -> None:
    if status not in CHANGE_STATUSES:
        raise ValueError(f"bad status {status!r}; expected one of {CHANGE_STATUSES}")
    _conn().execute("UPDATE changes SET status = ? WHERE change_id = ?", (status, change_id))


def latest_change_for_path(path: str, statuses: tuple[str, ...] | None = None) -> dict | None:
    sql, args = "SELECT * FROM changes WHERE path = ?", [path]
    if statuses:
        sql += f" AND status IN ({','.join('?' * len(statuses))})"
        args.extend(statuses)
    sql += f" ORDER BY {_CHG_ORDER} DESC LIMIT 1"
    row = _conn().execute(sql, args).fetchone()
    return _row_to_event(row) if row else None


def status_counts() -> dict[str, int]:
    rows = _conn().execute("SELECT status, COUNT(*) FROM changes GROUP BY status").fetchall()
    counts = {s: 0 for s in CHANGE_STATUSES}
    counts.update({r[0]: r[1] for r in rows})
    return counts


def last_change_at() -> str | None:
    row = _conn().execute("SELECT MAX(detected_at) FROM changes").fetchone()
    return row[0] if row else None


# ---------------------------------------------------------------- verdicts (§6)

def save_verdict(v: dict) -> str:
    """Store a verdict (already validated by the brain). Assigns verdict_id and created_at.

    Also moves its change from pending/processing to 'judged'.
    """
    with _tx() as c:
        vid = _next_id(c, "vrd")
        vv = {"verdict_id": vid, **{k: val for k, val in v.items() if k != "verdict_id"}, "created_at": now_iso()}
        c.execute(
            "INSERT INTO verdicts(verdict_id, change_id, verdict, created_at, verdict_json) VALUES (?,?,?,?,?)",
            (vid, vv.get("change_id"), vv.get("verdict"), vv["created_at"], json.dumps(vv, ensure_ascii=False)),
        )
        c.execute(
            "UPDATE changes SET status = 'judged' WHERE change_id = ? AND status IN ('pending', 'processing')",
            (vv.get("change_id"),),
        )
    return vid


def get_verdicts(change_id: str) -> list[dict]:
    rows = _conn().execute(
        "SELECT verdict_json FROM verdicts WHERE change_id = ? ORDER BY CAST(substr(verdict_id, 5) AS INTEGER)",
        (change_id,),
    ).fetchall()
    return [json.loads(r[0]) for r in rows]


def get_verdict(verdict_id: str) -> dict | None:
    row = _conn().execute("SELECT verdict_json FROM verdicts WHERE verdict_id = ?", (verdict_id,)).fetchone()
    return json.loads(row[0]) if row else None


# ---------------------------------------------------------------- audit log

def audit(actor: str, action: str, details: dict | None = None) -> None:
    """Append to audit_log. Never raises: a failed audit write must not break a revert."""
    try:
        if actor not in ACTORS:
            log.warning("audit: unknown actor %r", actor)
        if action not in AUDIT_ACTIONS:
            log.warning("audit: unknown action %r", action)
        _conn().execute(
            "INSERT INTO audit_log(ts, actor, action, details_json) VALUES (?,?,?,?)",
            (now_iso(), actor, action, json.dumps(details or {}, ensure_ascii=False, default=str)),
        )
    except Exception:
        log.exception("audit write failed: %s %s", actor, action)


def list_audit(limit: int = 500, since_id: int = 0) -> list[dict]:
    rows = _conn().execute(
        "SELECT id, ts, actor, action, details_json FROM audit_log WHERE id > ? ORDER BY id LIMIT ?",
        (since_id, int(limit)),
    ).fetchall()
    return [{"id": r[0], "ts": r[1], "actor": r[2], "action": r[3], "details": json.loads(r[4] or "{}")}
            for r in rows]


# ---------------------------------------------------------------- watcher heartbeat

def heartbeat() -> None:
    _set_meta("watcher_heartbeat", now_iso())


def clear_heartbeat() -> None:
    _set_meta("watcher_heartbeat", None)


def watcher_alive() -> bool:
    ts = _get_meta("watcher_heartbeat")
    if not ts:
        return False
    try:
        age = (datetime.now(timezone.utc) - parse_iso(ts)).total_seconds()
    except ValueError:
        return False
    return age < HEARTBEAT_MAX_AGE_S


# ---------------------------------------------------------------- backups & baseline

def new_backup_id() -> str:
    """Reserve the next bkp_<n> (the file is written before the row is inserted)."""
    with _tx() as c:
        return _next_id(c, "bkp")


def insert_backup(backup_id: str, path: str, sha256: str, stored_path: str) -> None:
    _conn().execute(
        "INSERT INTO backups(backup_id, path, sha256, stored_path, created_at) VALUES (?,?,?,?,?)",
        (backup_id, path, sha256, stored_path, now_iso()),
    )


def get_backup(backup_id: str) -> dict | None:
    row = _conn().execute("SELECT * FROM backups WHERE backup_id = ?", (backup_id,)).fetchone()
    return dict(row) if row else None


def get_baseline(path: str) -> dict | None:
    row = _conn().execute("SELECT * FROM baseline WHERE path = ?", (path,)).fetchone()
    return dict(row) if row else None


def set_baseline(path: str, sha256: str, backup_id: str, entropy: float) -> None:
    _conn().execute(
        "INSERT OR REPLACE INTO baseline(path, sha256, backup_id, entropy, updated_at) VALUES (?,?,?,?,?)",
        (path, sha256, backup_id, float(entropy), now_iso()),
    )


def delete_baseline(path: str) -> None:
    _conn().execute("DELETE FROM baseline WHERE path = ?", (path,))


def list_baseline() -> list[dict]:
    return [dict(r) for r in _conn().execute("SELECT * FROM baseline ORDER BY path").fetchall()]


def count_baseline() -> int:
    return int(_conn().execute("SELECT COUNT(*) FROM baseline").fetchone()[0])
