"""Change-notes parser (CONTRACTS §4).

File format, one note per line (local time, '#' lines and blank lines ignored):
    2026-12-05 15:02 | Marek | app/config.yaml | changed web port to 8080 because of firewall issue

Target may be an exact path, a glob (``ssh/*``, ``*.yaml``) or a folder ending with ``/``.
note_id is derived from the line number (``note_<line_no>``) so it stays stable between calls.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

log = logging.getLogger("knowledge.notes")

_LINE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})\s+(\d{1,2}:\d{2})\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|\s*(.*?)\s*$")


def _to_utc_iso(date_s: str, time_s: str) -> str:
    local = datetime.strptime(f"{date_s} {time_s}", "%Y-%m-%d %H:%M")
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # naive = system local time


def normalize_path(p: str) -> str:
    p = (p or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    for prefix in ("demo/protected/",):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p.lstrip("/")


def parse_notes(path: str | Path) -> list[dict]:
    """Parse the change-notes file. Missing file -> []. Malformed lines are skipped (logged)."""
    path = Path(path)
    if not path.exists():
        return []
    notes = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            log.warning("change notes line %d ignored (bad format): %r", line_no, raw)
            continue
        date_s, time_s, author, target, text = m.groups()
        try:
            ts = _to_utc_iso(date_s, time_s)
        except ValueError:
            log.warning("change notes line %d ignored (bad date/time): %r", line_no, raw)
            continue
        notes.append({
            "note_id": f"note_{line_no}",
            "ts": ts,
            "author": author,
            "target": normalize_path(target),
            "text": text,
            "line_no": line_no,
        })
    return notes


def target_matches(target: str, path: str) -> bool:
    target, path = normalize_path(target), normalize_path(path)
    if not target:
        return False
    if target == path or fnmatchcase(path, target):
        return True
    return target.endswith("/") and path.startswith(target)


def filter_notes(notes: list[dict], since_minutes: int | None = 120, path: str | None = None,
                 now: datetime | None = None) -> list[dict]:
    """Keep notes newer than now - since_minutes (None/<=0 = all) and matching path (None = all)."""
    out = notes
    if since_minutes is not None and since_minutes > 0:
        now = now or datetime.now(timezone.utc)
        cutoff = (now - timedelta(minutes=since_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out = [n for n in out if n["ts"] >= cutoff]
    if path:
        out = [n for n in out if target_matches(n["target"], path)]
    return out
