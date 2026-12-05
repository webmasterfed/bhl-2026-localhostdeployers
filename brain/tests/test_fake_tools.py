from brain import _stubs, fake_tools as ft
from brain.validate import validate_verdict


def setup_function(_):
    ft.reset(); _stubs.reset()


def test_pending_is_stateful():
    first = ft.list_pending_changes()["changes"]
    assert [c["change_id"] for c in first] == ["chg_12", "chg_13", "chg_15"]
    assert ft.list_pending_changes()["changes"] == []
    assert ft.get_change("chg_12")["status"] == "processing"


def test_tool_shapes():
    assert ft.get_change("nope") == {"error": "unknown change_id 'nope'"}
    assert ft.get_change_notes(path="ssh/authorized_keys")["notes"][0]["note_id"] == "note_2"
    assert ft.search_playbooks("ssh authorized_keys key")["results"][0]["technique_id"] == "T1098.004"
    assert ft.search_playbooks("zzz")["results"] == []
    assert ft.get_technique("T1486")["technique_id"] == "T1486"
    assert "error" in ft.get_technique("T0000")
    assert ft.get_status()["pending"] == 3
    for t in ft.TOOLS:
        assert t["parameters"]["type"] == "object" and callable(t["fn"])


def test_fixture_verdict_validates_against_fixture_change():
    from brain.fake_tools import load_fixture
    v = load_fixture("verdict_theirs")
    change = ft.get_change("chg_12")
    srcs = {(s["source_file"], s["section"]) for s in v["sources"]}
    assert validate_verdict(v, change, srcs, {"note_2"}) == []


def test_preview_and_actions():
    p = _stubs.preview("chg_12", {"type": "revert_hunks", "hunk_ids": [2]})
    assert "root@kali" in p["old_text"] and "root@kali" not in p["new_text"] and "ania@backup" in p["new_text"]
    assert _stubs.revert_hunks("chg_12", [2])["ok"]
    assert ft.get_change("chg_12")["status"] == "reverted"
