from datetime import datetime, timedelta, timezone

from sensing import actions, db, export_audit
from sensing.tests.conftest import write
from sensing.watcher import Watcher

KEYS = "# keys\nssh-ed25519 AAAA marek@laptop\n"
EVIL = "ssh-rsa CCCC root@kali"


def _incident(cfg, protected):
    write(protected, "ssh/authorized_keys", KEYS)
    w = Watcher(cfg, mode="poll")
    w.setup()
    write(protected, "ssh/authorized_keys", KEYS + EVIL + "\n")
    cid = w.process_path("ssh/authorized_keys")
    db.claim_pending(10)
    db.save_verdict({
        "change_id": cid, "verdict": "THEIRS", "confidence": "high",
        "reason": "Unexplained root@kali key.", "evidence": [{"hunk_id": 1, "text": EVIL}],
        "matched_note_ids": [],
        "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
                     "section": "## 2. Response", "technique_id": "T1098.004"}],
        "recommended_action": {"type": "revert_hunks", "hunk_ids": [1]},
    })
    act = {"type": "revert_hunks", "change_id": cid, "hunk_ids": [1]}
    for actor in ("agent", "agent"):  # P1 and P3 both log the same request
        db.audit(actor, "permission_requested", {"request_id": "perm_1", "action": act})
    db.audit("operator", "permission_answered", {"request_id": "perm_1", "action": act, "answer": "approved"})
    assert actions.revert_hunks(cid, [1])["ok"]
    db.audit("agent", "llm_called", {"model": "m", "step": 1, "latency_ms": 1500,
                                     "prompt_tokens": 100, "completion_tokens": 20})
    return cid


def test_report_tells_the_story(cfg, protected):
    cid = _incident(cfg, protected)
    text = export_audit.build_report()
    assert text.startswith("# Incident report")
    assert f"### {cid} · `ssh/authorized_keys` · modified · **reverted**" in text
    assert "+" + EVIL in text                       # the diff
    assert "THEIRS" in text and "T1098.004" in text  # verdict with its source
    assert "operator **approved**: revert hunks [1]" in text
    assert "reverted hunks [1]" in text
    assert text.count("asked operator: revert hunks [1]") == 2  # once per change section, once in timeline
    assert "| LLM calls | 1, 1.5 s in total, 120 tokens |" in text


def test_report_filters(cfg, protected):
    cid = _incident(cfg, protected)
    other = db.save_change({"path": "x.txt", "kind": "created", "detected_at": "2026-12-05T15:00:00Z",
                            "hunks": [], "status": "pending"})
    db.audit("watcher", "change_detected", {"change_id": other, "path": "x.txt", "kind": "created", "hunks": 0})
    only = export_audit.build_report(change_ids=[cid])
    assert cid in only and "x.txt" not in only
    future = export_audit.build_report(since=datetime.now(timezone.utc) + timedelta(minutes=5))
    assert "_No changes in this window._" in future and "_empty_" in future


def test_cli_writes_file(cfg, protected, capsys):
    _incident(cfg, protected)
    assert export_audit.main([]) == 0
    (report,) = (cfg["data_dir"] / "reports").glob("audit_*.md")
    assert "# Incident report" in report.read_text(encoding="utf-8")
    assert export_audit.main(["--out", "-", "--change", "1"]) == 0
    assert "chg_1" in capsys.readouterr().out
