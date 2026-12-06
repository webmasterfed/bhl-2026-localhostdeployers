"""Validate contracts/fixtures/{verdict_theirs.json, brain_events.jsonl, permission_request.json}
against CONTRACTS §6 and §8. Runs with pytest or plain `python brain/tests/test_fixtures.py`."""
from __future__ import annotations

import json
from pathlib import Path

FIX = Path(__file__).resolve().parents[2] / "contracts" / "fixtures"

VERDICTS = {"SAFE", "REVIEW", "DANGEROUS"}
CONFIDENCE = {"low", "medium", "high"}
ACTIONS = {"accept", "revert_hunks", "restore_file", "ask_human"}
EVENT_TYPES = {"text", "tool_start", "tool_end", "verdict", "alert"}
TOOL_KINDS = {"read", "edit", "delete", "search", "execute", "think", "other"}
TOOL_STATUS = {"completed", "failed"}
ALERT_LEVELS = {"green", "yellow", "red"}
LEVEL_FOR_VERDICT = {"SAFE": "green", "REVIEW": "yellow", "DANGEROUS": "red"}
VERDICT_KEYS = {"verdict_id", "change_id", "verdict", "confidence", "reason", "evidence",
                "sources", "recommended_action", "decided_by", "classifier_score", "created_at"}


def _json(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _events():
    lines = (FIX / "brain_events.jsonl").read_text(encoding="utf-8").splitlines()
    assert lines, "brain_events.jsonl is empty"
    out = []
    for n, line in enumerate(lines, 1):
        assert line.strip(), f"blank line {n}"
        out.append(json.loads(line))
    return out


def check_verdict(v):
    assert set(v) - {"tool_calls"} == VERDICT_KEYS, set(v) ^ VERDICT_KEYS      # tool_calls: agent verdicts only
    assert v["verdict"] in VERDICTS
    assert v["confidence"] in CONFIDENCE
    assert v["recommended_action"]["type"] in ACTIONS
    if v["recommended_action"]["type"] == "revert_hunks":
        assert v["recommended_action"]["hunk_ids"] and all(
            isinstance(h, int) for h in v["recommended_action"]["hunk_ids"])
    for e in v["evidence"]:
        assert isinstance(e["hunk_id"], int) and e["text"]
        assert "…" not in e["text"] and "..." not in e["text"]
    for s in v["sources"]:
        assert set(s) == {"source_file", "section", "technique_id"}
    assert v["decided_by"] in ("rules", "classifier", "agent")
    assert v["classifier_score"] is None or 0 <= v["classifier_score"] <= 1


def test_verdict_theirs():
    v = _json("verdict_theirs.json")
    check_verdict(v)
    assert v["verdict_id"] == "vrd_5" and v["change_id"] == "chg_12"
    assert v["verdict"] == "DANGEROUS" and v["confidence"] == "high"
    assert v["decided_by"] == "classifier" and v["classifier_score"] > 0.85
    assert v["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [2]}
    assert v["evidence"][0]["hunk_id"] == 2 and v["evidence"][0]["text"].endswith(" root@kali")
    assert v["sources"] == [{
        "source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
        "section": "## 2. Response", "technique_id": "T1098.004"}]


def test_events():
    events = _events()
    assert events[0]["type"] == "text"
    open_tools = {}
    verdict_ids = set()
    for e in events:
        assert e["type"] in EVENT_TYPES, e
        t = e["type"]
        if t == "text":
            assert isinstance(e["text"], str) and e["text"]
        elif t == "tool_start":
            assert {"id", "tool", "title", "kind"} <= set(e) and e["kind"] in TOOL_KINDS
            assert e["id"] not in open_tools
            open_tools[e["id"]] = e["tool"]
        elif t == "tool_end":
            assert e["id"] in open_tools, f"tool_end without tool_start: {e['id']}"
            assert e["status"] in TOOL_STATUS and e["summary"]
            del open_tools[e["id"]]
        elif t == "verdict":
            check_verdict(e["verdict"])
            verdict_ids.add(e["verdict"]["verdict_id"])
        elif t == "alert":
            assert e["level"] in ALERT_LEVELS and e["title"]
            assert e["verdict_id"] in verdict_ids, "alert before its verdict"
    assert not open_tools, f"unfinished tools: {open_tools}"
    # all four required tools appear, ids t1..t4 first
    starts = [e for e in events if e["type"] == "tool_start"]
    assert [(s["id"], s["tool"]) for s in starts[:4]] == [
        ("t1", "get_change"), ("t2", "get_change_notes"),
        ("t3", "search_playbooks"), ("t4", "submit_verdict")]
    # the three cases: red/green/yellow, verdict level consistent
    alerts = [e for e in events if e["type"] == "alert"]
    assert [a["level"] for a in alerts] == ["red", "green", "yellow"]
    by_id = {e["verdict"]["verdict_id"]: e["verdict"] for e in events if e["type"] == "verdict"}
    for a in alerts:
        assert LEVEL_FOR_VERDICT[by_id[a["verdict_id"]]["verdict"]] == a["level"]
    assert alerts[0]["title"] == "DANGEROUS: ssh/authorized_keys" and alerts[0]["verdict_id"] == "vrd_5"
    assert by_id["vrd_6"]["decided_by"] == "classifier" and by_id["vrd_7"]["decided_by"] == "agent"
    # first verdict event == verdict_theirs.json
    assert by_id["vrd_5"] == _json("verdict_theirs.json")
    assert any(e["type"] == "text" and e["text"].strip() == "Reverted 1 hunk in ssh/authorized_keys."
               for e in events)


def test_permission_request():
    p = _json("permission_request.json")
    assert set(p) == {"request_id", "title", "action", "path", "old_text", "new_text", "explanation"}
    assert p["request_id"] == "perm_3"
    assert p["action"] == {"type": "revert_hunks", "change_id": "chg_12", "hunk_ids": [2]}
    assert p["action"]["type"] in ACTIONS
    assert p["path"] == "ssh/authorized_keys"
    assert p["explanation"] == "Removes key 'root@kali' (DANGEROUS, T1098.004)."
    assert p["old_text"].count("\n") > 3 and "root@kali" in p["old_text"] and "ania@backup" in p["old_text"]
    assert "root@kali" not in p["new_text"] and "ania@backup" in p["new_text"]
    # new_text is old_text minus exactly the malicious key line
    kali = _json("verdict_theirs.json")["evidence"][0]["text"]
    assert p["old_text"].replace(kali + "\n", "") == p["new_text"]


if __name__ == "__main__":
    for fn in (test_verdict_theirs, test_events, test_permission_request):
        fn()
        print("PASS", fn.__name__)
