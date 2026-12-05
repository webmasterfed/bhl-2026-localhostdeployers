import json

from sensing import db
from sensing.tools import TOOLS, get_change, get_file_history, get_status, list_pending_changes
from sensing.util import normalize_rel


def _ev(path="a.txt", **kw):
    ev = {"change_id": None, "path": path, "kind": "modified", "detected_at": "2026-12-05T15:00:00Z",
          "old_sha256": "a", "new_sha256": "b", "entropy_before": 4.0, "entropy_after": 4.1,
          "is_binary": False, "looks_encrypted": False, "backup_id": "bkp_1", "hunks": [],
          "diff_truncated": False, "status": "pending"}
    ev.update(kw)
    return ev


def test_ids_increment_numerically(cfg):
    ids = [db.save_change(_ev()) for _ in range(11)]
    assert ids[0] == "chg_1" and ids[-1] == "chg_11"
    assert [c["change_id"] for c in db.list_changes()][-1] == "chg_11"  # numeric, not text order


def test_save_verdict_sets_judged(cfg):
    cid = db.save_change(_ev())
    vid = db.save_verdict({"change_id": cid, "verdict": "DANGEROUS", "confidence": "high"})
    assert vid == "vrd_1"
    assert db.get_change(cid)["status"] == "judged"
    (v,) = db.get_verdicts(cid)
    assert v["verdict_id"] == vid and v["created_at"].endswith("Z")


def test_claim_pending_marks_processing(cfg):
    a, b = db.save_change(_ev()), db.save_change(_ev("b.txt"))
    out = list_pending_changes(limit=1)
    assert [c["change_id"] for c in out["changes"]] == [a]
    assert db.get_change(a)["status"] == "processing" and db.get_change(b)["status"] == "pending"
    assert list_pending_changes()["changes"][0]["change_id"] == b
    assert list_pending_changes()["changes"] == []


def test_claim_pending_encrypted_first(cfg):
    a = db.save_change(_ev("a.txt"))
    b = db.save_change(_ev("b.txt"))
    e1 = db.save_change(_ev("c.csv", looks_encrypted=True, is_binary=True))
    e2 = db.save_change(_ev("d.docx", looks_encrypted=True, is_binary=True))
    assert [c["change_id"] for c in list_pending_changes(limit=1)["changes"]] == [e1]
    assert [c["change_id"] for c in list_pending_changes(limit=10)["changes"]] == [e2, a, b]
    assert all(db.get_change(x)["status"] == "processing" for x in (a, b, e1, e2))


def test_reset_processing(cfg):
    a, b = db.save_change(_ev()), db.save_change(_ev("b.txt"))
    db.claim_pending(10)
    db.set_change_status(b, "judged")
    assert db.reset_processing() == 1
    assert db.get_change(a)["status"] == "pending" and db.get_change(b)["status"] == "judged"


def test_audit_and_heartbeat(cfg):
    db.audit("watcher", "change_detected", {"change_id": "chg_1"})
    db.audit("nobody", "weird_action", {})  # logged with a warning, never raises
    assert [a["action"] for a in db.list_audit()] == ["change_detected", "weird_action"]
    assert not db.watcher_alive()
    db.heartbeat()
    assert db.watcher_alive()


def test_tools_registry_shape():
    assert [t["name"] for t in TOOLS] == ["list_pending_changes", "get_change", "get_file_history", "get_status"]
    for t in TOOLS:
        assert t["parameters"]["type"] == "object" and callable(t["fn"]) and t["description"]
        json.dumps({k: v for k, v in t.items() if k != "fn"})


def test_tools_never_raise(cfg):
    assert "error" in get_change(change_id="chg_404")
    assert "error" in get_change()                       # missing argument
    assert "error" not in get_status(unexpected="x")     # unknown args ignored
    assert list_pending_changes(limit="abc")["changes"] == []


def test_tools_accept_sloppy_input(cfg):
    cid = db.save_change(_ev("ssh/authorized_keys"))
    assert get_change(change_id=cid.split("_")[1])["change_id"] == cid
    hist = get_file_history(path="demo\\protected\\ssh\\authorized_keys", limit="3")
    assert hist["items"][0]["change_id"] == cid


def test_get_status(cfg):
    db.save_change(_ev())
    s = get_status()
    assert set(s) == {"watched_files", "pending", "judged", "reverted", "last_change_at", "watcher_alive"}
    assert s["pending"] == 1 and s["last_change_at"] == "2026-12-05T15:00:00Z"


def test_normalize_rel(tmp_path):
    root = tmp_path / "protected"
    assert normalize_rel("./ssh/authorized_keys", root) == "ssh/authorized_keys"
    assert normalize_rel("protected/app/config.yaml", root) == "app/config.yaml"
    assert normalize_rel(str(root / "a" / "b.txt"), root) == "a/b.txt"
