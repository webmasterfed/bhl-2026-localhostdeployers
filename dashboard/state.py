"""Read-only view of data/app.db for the situation-room dashboard.

Opens SQLite with `PRAGMA query_only=ON` (WAL-safe, never writes, never creates tables).
`build_state(db_path, config)` returns the JSON served at /api/state.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

HEARTBEAT_MAX_AGE_S = 15
TIMELINE_LIMIT = 50
AUDIT_LIMIT = 20
_ACTION_ROWS = 3000  # how far back in the audit log we look for what happened to each change


def _connect(db_path: Path) -> sqlite3.Connection | None:
    if not Path(db_path).exists():
        return None
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA query_only=ON")
    return conn


def _rows(conn, sql: str, args: tuple = ()) -> list:
    try:
        return conn.execute(sql, args).fetchall()
    except sqlite3.Error:
        return []


def _parse(ts: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat((ts or "").replace("Z", "+00:00"))
    except ValueError:
        return None


def _json(text: str | None) -> dict:
    try:
        return json.loads(text or "{}")
    except ValueError:
        return {}


_LEGACY = {"THEIRS": "DANGEROUS", "OURS": "SAFE", "UNSURE": "REVIEW"}  # verdict names of older runs


def _decider_text(v: dict) -> str:
    by = v.get("decided_by")
    if by == "classifier":
        s = v.get("classifier_score")
        return f"classifier {s:.2f}" if isinstance(s, (int, float)) else "classifier"
    if by == "agent":
        n = v.get("tool_calls")
        return f"AI agent · {n} tools" if isinstance(n, int) else "AI agent"
    return by or "—"


def _actions(conn) -> dict[str, str]:
    """change_id -> what the operator/agent did (reverted / restored / accepted / kept)."""
    out: dict[str, str] = {}
    req_change: dict[str, str] = {}
    rows = _rows(conn, "SELECT action, details_json FROM audit_log ORDER BY id DESC LIMIT ?", (_ACTION_ROWS,))
    for r in reversed(rows):  # oldest first, so the latest event wins
        d = _json(r["details_json"])
        cid = d.get("change_id") or (d.get("action") or {}).get("change_id")
        act = r["action"]
        if act == "permission_requested" and cid:
            req_change[d.get("request_id", "")] = cid
        elif act == "permission_answered":
            cid = cid or req_change.get(d.get("request_id", ""))
            if cid and d.get("answer") == "rejected":
                out[cid] = "kept"
        elif act in ("hunks_reverted", "file_restored", "change_accepted") and cid and d.get("ok", True):
            out[cid] = {"hunks_reverted": "reverted", "file_restored": "restored", "change_accepted": "accepted"}[act]
    return out


def _action_for(status: str, acted: str | None, has_verdict: bool) -> str:
    if status == "reverted":
        return acted if acted in ("reverted", "restored") else "reverted"
    if status == "accepted":
        return "accepted"
    if acted:
        return acted
    return "pending" if has_verdict else "judging"


def empty_state(config: dict, error: str | None = None) -> dict:
    return {"product": "Aegis", "now": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "watcher_alive": False, "model": config.get("ollama_model", "?"), "offline": True,
            "counters": {"watched_files": 0, "changes_today": 0, "dangerous_blocked": 0, "avg_verdict_seconds": None},
            "files": [], "timeline": [], "audit": [], "error": error}


def build_state(db_path: str | Path, config: dict | None = None) -> dict:
    config = config or {}
    conn = _connect(Path(db_path))
    if conn is None:
        return empty_state(config, "database not found yet — start the watcher")
    try:
        return _build(conn, config)
    except sqlite3.Error as exc:
        return empty_state(config, f"database busy: {exc}")
    finally:
        conn.close()


def _build(conn: sqlite3.Connection, config: dict) -> dict:
    now = datetime.now(timezone.utc)
    st = empty_state(config)

    hb = _rows(conn, "SELECT value FROM meta WHERE key='watcher_heartbeat'")
    ts = _parse(hb[0][0]) if hb else None
    st["watcher_alive"] = bool(ts and (now - ts).total_seconds() < HEARTBEAT_MAX_AGE_S)

    order = "CAST(substr(change_id, 5) AS INTEGER)"
    changes = {r["change_id"]: r for r in _rows(conn, f"SELECT * FROM changes ORDER BY {order} DESC LIMIT 500")}
    verdicts: dict[str, dict] = {}  # latest verdict per change
    for r in _rows(conn, "SELECT change_id, verdict_json FROM verdicts "
                         "ORDER BY CAST(substr(verdict_id, 5) AS INTEGER) DESC LIMIT 1000"):
        verdicts.setdefault(r["change_id"], _json(r["verdict_json"]))
    acted = _actions(conn)

    timeline = []
    for cid, c in changes.items():
        v = verdicts.get(cid)
        ev = _json(c["event_json"])
        item = {"change_id": cid, "path": c["path"], "kind": c["kind"], "detected_at": c["detected_at"],
                "status": c["status"], "verdict": _LEGACY.get(v.get("verdict"), v.get("verdict")) if v else None,
                "decided_by": _decider_text(v) if v else "waiting for verdict",
                "action": _action_for(c["status"], acted.get(cid), v is not None)}
        if v:
            item["detail"] = {"reason": v.get("reason", ""), "confidence": v.get("confidence"),
                              "evidence": v.get("evidence") or [], "sources": v.get("sources") or [],
                              "technique": sorted({s["technique_id"] for s in v.get("sources") or []
                                                   if s.get("technique_id")}),
                              "recommended_action": (v.get("recommended_action") or {}).get("type"),
                              "classifier_score": v.get("classifier_score"), "created_at": v.get("created_at")}
        else:
            item["detail"] = {"reason": "Not judged yet.", "evidence": [], "sources": [], "technique": [],
                              "entropy_after": ev.get("entropy_after")}
        timeline.append(item)
    st["timeline"] = timeline[:TIMELINE_LIMIT]

    latest_by_path: dict[str, dict] = {}
    for item in timeline:  # newest first: first seen = latest
        latest_by_path.setdefault(item["path"], item)
    baseline = [r["path"] for r in _rows(conn, "SELECT path FROM baseline ORDER BY path")]
    files = []
    for p in sorted(set(baseline) | set(latest_by_path)):
        it = latest_by_path.get(p)
        files.append({"path": p, "verdict": it["verdict"] if it else None, "action": it["action"] if it else None,
                      "change_id": it["change_id"] if it else None, "last_change": it["detected_at"] if it else None})
    st["files"] = files

    today = now.strftime("%Y-%m-%d")
    secs = []
    for cid, v in verdicts.items():
        a, b = _parse(changes[cid]["detected_at"]) if cid in changes else None, _parse(v.get("created_at"))
        if a and b and b >= a:
            secs.append((b - a).total_seconds())
    st["counters"] = {
        "watched_files": len(baseline),
        "changes_today": sum(1 for c in changes.values() if (c["detected_at"] or "").startswith(today)),
        "dangerous_blocked": sum(1 for cid, v in verdicts.items() if v.get("verdict") in ("DANGEROUS", "THEIRS")
                                 and cid in changes and changes[cid]["status"] == "reverted"),
        "avg_verdict_seconds": round(sum(secs) / len(secs), 1) if secs else None,
    }

    audit = _rows(conn, "SELECT id, ts, actor, action, details_json FROM audit_log ORDER BY id DESC LIMIT ?",
                  (AUDIT_LIMIT,))
    st["audit"] = [{"id": r["id"], "ts": r["ts"], "actor": r["actor"], "action": r["action"],
                    "summary": _audit_summary(_json(r["details_json"]))} for r in audit]
    return st


def _audit_summary(d: dict) -> str:
    bits = []
    for key in ("tool", "change_id", "path", "verdict", "answer", "model", "reason"):
        if d.get(key) not in (None, ""):
            bits.append(f"{key}={d[key]}")
    return " ".join(bits)[:140]
