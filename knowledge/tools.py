"""Knowledge tools for the Brain (CONTRACTS §5, §7).

TOOLS: get_change_notes, search_playbooks, get_technique.
Every fn returns a JSON-serialisable dict and never raises; on failure -> {"error": "..."}.
Read-only. No stdout output (stdout is the ACP channel in Process B).
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from pathlib import Path

from knowledge import notes as _notes

log = logging.getLogger("knowledge.tools")

REPO_ROOT = Path(__file__).resolve().parents[1]
SNIPPET_MAX = 400
DESCRIPTION_MAX = 1200
RUNBOOK_BOOST = 1.25      # prefer our runbooks over raw MITRE text on similar matches
TECHNIQUE_BOOST = 1.5     # rows tagged with a technique ID that appears in the query
MAX_PER_FILE = 2
_STOPWORDS = set("""a an and are as at be by for from has have in into is it its of on or that the this
to was were will with what which who how why when where file files line lines changed change""".split())


def _config() -> dict:
    try:
        from contracts.config import load_config  # P2's loader, when present
        return load_config()
    except Exception:
        pass
    try:
        return json.loads((REPO_ROOT / "config.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _index_path() -> Path:
    return REPO_ROOT / _config().get("knowledge_dir", "knowledge/data") / "index.db"


def _notes_path() -> Path:
    return REPO_ROOT / _config().get("change_notes_path", "demo/change_notes.md")


def _connect() -> sqlite3.Connection:
    db = _index_path()
    if not db.exists():
        from knowledge import build_index  # self-heal: build from local files (offline)
        log.warning("index missing, building %s", db)
        build_index.build(db_path=db)
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _shorten(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3].rsplit(" ", 1)[0] + "..."


def _resolve_id(con: sqlite3.Connection, tid: str) -> str:
    row = con.execute("SELECT new_id FROM aliases WHERE old_id = ?", (tid,)).fetchone()
    return row["new_id"] if row else tid


# ---------- tools ----------

def get_change_notes(since_minutes: int = 120, path: str | None = None) -> dict:
    try:
        notes = _notes.parse_notes(_notes_path())
        return {"notes": _notes.filter_notes(notes, int(since_minutes) if since_minutes is not None else None, path)}
    except Exception as e:
        log.exception("get_change_notes failed")
        return {"error": f"get_change_notes failed: {e}"}


def search_playbooks(query: str, k: int = 3) -> dict:
    try:
        k = max(1, min(int(k or 3), 10))
        query = query or ""
        tokens = [t for t in dict.fromkeys(re.findall(r"[a-z0-9_]+", query.lower()))
                  if len(t) > 1 and t not in _STOPWORDS]
        if not tokens:
            return {"results": []}
        match = " OR ".join(f'"{t}"' for t in tokens)
        cols = "d.id, d.kind, d.technique_id, d.title, d.section, d.text, d.source_file"
        con = _connect()
        try:
            wanted_ids = {_resolve_id(con, t.upper()) for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", query, re.I)}
            rows = con.execute(
                f"SELECT {cols}, bm25(docs_fts, 2.0, 1.0) AS rank "
                "FROM docs_fts JOIN docs d ON d.id = docs_fts.rowid "
                "WHERE docs_fts MATCH ? ORDER BY rank LIMIT 60", (match,)).fetchall()
            scored = []
            for r in rows:
                x = -r["rank"]
                if r["kind"] == "runbook":
                    x *= RUNBOOK_BOOST
                scored.append((x, r["kind"] == "runbook", r))
            scored.sort(key=lambda s: (s[0], s[1]), reverse=True)

            # Focus technique(s): IDs named in the query, else the technique of the best hit.
            # Their rows (runbook + MITRE entry) are lifted, and pulled in by ID if full-text missed them,
            # so the agent can always cite the official MITRE text next to our runbook.
            focus = set(wanted_ids)
            if not focus and scored and scored[0][2]["technique_id"]:
                focus = {scored[0][2]["technique_id"]}
            if focus:
                top_x = scored[0][0] if scored else 5.0
                seen = {r["id"] for _, _, r in scored}
                for tid in sorted(focus):
                    for r in con.execute(f"SELECT {cols} FROM docs d WHERE d.technique_id = ?", (tid,)):
                        if r["id"] not in seen:
                            seen.add(r["id"])
                            scored.append((top_x * 0.6, r["kind"] == "runbook", r))
                top_id = scored[0][2]["id"] if scored and not wanted_ids else None
                scored = [(max(x, top_x * 0.6) * TECHNIQUE_BOOST if r["technique_id"] in focus and r["id"] != top_id
                           else x, rb, r) for x, rb, r in scored]
                scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
        finally:
            con.close()
        picked, per_file = [], {}
        for s in scored:  # at most MAX_PER_FILE hits per file, so runbook + MITRE both get cited
            f = s[2]["source_file"]
            if per_file.get(f, 0) < MAX_PER_FILE:
                per_file[f] = per_file.get(f, 0) + 1
                picked.append(s)
        if len(picked) < k:  # few distinct files: fill up with the remaining best hits
            picked += [s for s in scored if s not in picked][: k - len(picked)]
        results = [{
            "source_file": r["source_file"],
            "section": r["section"],
            "technique_id": r["technique_id"],
            "title": r["title"],
            "snippet": _shorten(r["text"], SNIPPET_MAX),
            "score": round(x / (x + 5.0), 2),
        } for x, _, r in picked[:k]]
        return {"results": results}
    except Exception as e:
        log.exception("search_playbooks failed")
        return {"error": f"search_playbooks failed: {e}"}


def get_technique(technique_id: str) -> dict:
    try:
        requested = (technique_id or "").strip().upper()
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", requested):
            return {"error": f"invalid technique_id {technique_id!r}; expected like T1098 or T1098.004"}
        con = _connect()
        try:
            tid = _resolve_id(con, requested)
            row = con.execute("SELECT * FROM techniques WHERE technique_id = ?", (tid,)).fetchone()
        finally:
            con.close()
        if not row:
            return {"error": f"technique {requested} not found in local MITRE ATT&CK data"}
        out = {
            "technique_id": row["technique_id"],
            "name": row["name"],
            "description": _shorten(row["description"], DESCRIPTION_MAX),
            "mitigations": json.loads(row["mitigations_json"])[:5],
            "source_file": row["source_file"],
            "section": row["section"],
        }
        if tid != requested:
            out["note"] = f"{requested} is revoked in current ATT&CK; replaced by {tid}."
        return out
    except Exception as e:
        log.exception("get_technique failed")
        return {"error": f"get_technique failed: {e}"}


TOOLS: list[dict] = [
    {
        "name": "get_change_notes",
        "description": ("Read the team's change notes (what people say they changed, when and why). "
                        "Use it to check whether a detected change was announced by the team."),
        "parameters": {
            "type": "object",
            "properties": {
                "since_minutes": {"type": "integer", "default": 120,
                                  "description": "Only notes from the last N minutes (0 = all)."},
                "path": {"type": ["string", "null"], "default": None,
                         "description": "Only notes whose target matches this file path, e.g. ssh/authorized_keys."},
            },
            "required": [],
        },
        "fn": get_change_notes,
    },
    {
        "name": "search_playbooks",
        "description": ("Search local security runbooks and MITRE ATT&CK for guidance on a suspicious change. "
                        "Returns cited sections (source_file + section) you may quote as sources."),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string",
                          "description": "Keywords, e.g. 'new ssh key authorized_keys root@kali'."},
                "k": {"type": "integer", "default": 3, "minimum": 1, "maximum": 10,
                      "description": "Number of results."},
            },
            "required": ["query"],
        },
        "fn": search_playbooks,
    },
    {
        "name": "get_technique",
        "description": ("Get a MITRE ATT&CK technique by ID (e.g. T1098.004): name, description, mitigations. "
                        "Old revoked IDs are mapped to their current replacement."),
        "parameters": {
            "type": "object",
            "properties": {
                "technique_id": {"type": "string", "description": "ATT&CK ID like T1053.003 or T1486."},
            },
            "required": ["technique_id"],
        },
        "fn": get_technique,
    },
]
