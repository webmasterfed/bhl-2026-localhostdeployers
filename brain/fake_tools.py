"""Fake sensing + knowledge tools (CONTRACTS §7) built from fixtures.

Lookup order for fixtures: brain/tests/fixtures/ (deterministic, ours), then contracts/fixtures/.
State is module-level; call reset() between tests.
"""
from __future__ import annotations

import copy
import fnmatch
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIRS = [ROOT / "brain" / "tests" / "fixtures", ROOT / "contracts" / "fixtures"]
DEFAULT_CHANGES = ["change_ssh_theirs", "change_config_ours", "change_encrypted"]


def load_fixture(name: str) -> Any:
    for d in FIXTURE_DIRS:
        p = d / f"{name}.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
    raise FileNotFoundError(name)


class World:
    def __init__(self) -> None:
        self.changes: dict[str, dict] = {}
        self.order: list[str] = []
        self.reset()

    def reset(self, fixtures: list[str] | None = None) -> None:
        self.changes.clear()
        self.order.clear()
        for name in fixtures or DEFAULT_CHANGES:
            self.add(load_fixture(name))

    def add(self, change: dict) -> None:
        change = copy.deepcopy(change)
        self.changes[change["change_id"]] = change
        self.order.append(change["change_id"])


WORLD = World()


def reset(fixtures: list[str] | None = None) -> None:
    WORLD.reset(fixtures)


def _err(msg: str) -> dict:
    return {"error": msg}


# ---- sensing (P2) -------------------------------------------------------
def list_pending_changes(limit: int = 10) -> dict:
    out = []
    for cid in WORLD.order:
        c = WORLD.changes[cid]
        if c["status"] == "pending" and len(out) < int(limit):
            c["status"] = "processing"
            out.append(copy.deepcopy(c))
    return {"changes": out}


def get_change(change_id: str) -> dict:
    c = WORLD.changes.get(change_id)
    return copy.deepcopy(c) if c else _err(f"unknown change_id {change_id!r}")


def get_file_history(path: str, limit: int = 5) -> dict:
    items = [{"change_id": c["change_id"], "detected_at": c["detected_at"], "kind": c["kind"], "status": c["status"]}
             for c in WORLD.changes.values() if c["path"] == path]
    return {"items": items[: int(limit)]}


def get_status() -> dict:
    cs = list(WORLD.changes.values())
    count = lambda s: sum(1 for c in cs if c["status"] == s)  # noqa: E731
    return {"watched_files": 12, "pending": count("pending"), "judged": count("judged"),
            "reverted": count("reverted"),
            "last_change_at": max((c["detected_at"] for c in cs), default=None), "watcher_alive": True}


# ---- knowledge (P4) -----------------------------------------------------
def get_change_notes(since_minutes: int = 120, path: str | None = None) -> dict:
    notes = load_fixture("notes")["notes"]
    if path:
        notes = [n for n in notes if n["target"] == path or fnmatch.fnmatch(path, n["target"])]
    return {"notes": notes}


def search_playbooks(query: str, k: int = 3) -> dict:
    q = (query or "").lower()
    if re.search(r"ssh|authorized|key|persist", q):
        res = load_fixture("search_ssh")
    elif re.search(r"encrypt|ransom|entropy|locked|t1486", q):
        res = load_fixture("search_ransomware")
    else:
        res = {"results": []}
    return {"results": res["results"][: int(k)]}


def get_technique(technique_id: str) -> dict:
    try:
        return load_fixture(f"technique_{technique_id}")
    except FileNotFoundError:
        return _err(f"unknown technique {technique_id!r}")


def _tool(name: str, desc: str, props: dict, required: list[str], fn) -> dict:
    return {"name": name, "description": desc, "fn": fn,
            "parameters": {"type": "object", "properties": props, "required": required}}


_S, _I = {"type": "string"}, {"type": "integer"}

SENSING_TOOLS = [
    _tool("list_pending_changes", "List file changes waiting to be judged (marks them processing).",
          {"limit": _I}, [], list_pending_changes),
    _tool("get_change", "Get one change with its diff hunks.", {"change_id": _S}, ["change_id"], get_change),
    _tool("get_file_history", "Recent changes of one file.", {"path": _S, "limit": _I}, ["path"], get_file_history),
    _tool("get_status", "Watcher and change counters.", {}, [], get_status),
]
KNOWLEDGE_TOOLS = [
    _tool("get_change_notes", "Human change notes explaining planned changes (optionally for one path).",
          {"since_minutes": _I, "path": _S}, [], get_change_notes),
    _tool("search_playbooks", "Search incident playbooks / MITRE techniques.", {"query": _S, "k": _I},
          ["query"], search_playbooks),
    _tool("get_technique", "Get a MITRE technique by id, e.g. T1098.004.", {"technique_id": _S},
          ["technique_id"], get_technique),
]
TOOLS = SENSING_TOOLS + KNOWLEDGE_TOOLS
