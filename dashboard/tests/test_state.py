"""Run: python -m pytest dashboard/tests"""
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from dashboard.server import make_server
from dashboard.state import build_state
from sensing import db as sdb


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "app.db"
        conn = sdb.connect(self.path)  # real schema, as the watcher writes it
        conn.execute("INSERT INTO baseline VALUES ('ssh/authorized_keys','a','bkp_1',4.0,?)", (now(),))
        conn.execute("INSERT INTO baseline VALUES ('app/config.yaml','b','bkp_2',4.0,?)", (now(),))
        conn.execute("INSERT INTO meta VALUES ('watcher_heartbeat', ?)", (now(),))
        ev = json.dumps({"change_id": "chg_1", "path": "ssh/authorized_keys", "kind": "modified"})
        conn.execute("INSERT INTO changes VALUES ('chg_1','ssh/authorized_keys','modified',?, 'reverted', ?)", (now(), ev))
        v = {"verdict_id": "vrd_1", "change_id": "chg_1", "verdict": "DANGEROUS", "confidence": "high",
             "reason": "Unknown key.", "decided_by": "classifier", "classifier_score": 0.99,
             "evidence": [{"hunk_id": 1, "text": "ssh-rsa AAA root@kali"}],
             "sources": [{"source_file": "k.md", "section": "## 2", "technique_id": "T1098.004"}],
             "recommended_action": {"type": "revert_hunks", "hunk_ids": [1]}, "created_at": now()}
        conn.execute("INSERT INTO verdicts VALUES ('vrd_1','chg_1','DANGEROUS',?,?)", (now(), json.dumps(v)))
        conn.execute("INSERT INTO audit_log(ts,actor,action,details_json) VALUES (?,?,?,?)",
                     (now(), "agent", "hunks_reverted", json.dumps({"change_id": "chg_1", "ok": True})))
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_shape(self):
        s = build_state(self.path, {"ollama_model": "m"})
        for key in ("product", "watcher_alive", "model", "offline", "counters", "files", "timeline", "audit"):
            self.assertIn(key, s)
        self.assertTrue(s["watcher_alive"])
        self.assertEqual(s["model"], "m")
        self.assertEqual(s["counters"]["watched_files"], 2)
        self.assertEqual(s["counters"]["changes_today"], 1)
        self.assertEqual(s["counters"]["dangerous_blocked"], 1)
        self.assertIsNotNone(s["counters"]["avg_verdict_seconds"])
        item = s["timeline"][0]
        self.assertEqual((item["verdict"], item["action"], item["decided_by"]), ("DANGEROUS", "reverted", "classifier 0.99"))
        self.assertEqual(item["detail"]["technique"], ["T1098.004"])
        by_path = {f["path"]: f for f in s["files"]}
        self.assertEqual(by_path["ssh/authorized_keys"]["verdict"], "DANGEROUS")
        self.assertIsNone(by_path["app/config.yaml"]["verdict"])  # unchanged
        self.assertEqual(s["audit"][0]["action"], "hunks_reverted")

    def test_missing_db_is_empty_state_and_not_created(self):
        missing = Path(self.tmp.name) / "nope.db"
        s = build_state(missing, {})
        self.assertEqual(s["timeline"], [])
        self.assertFalse(s["watcher_alive"])
        self.assertFalse(missing.exists())

    def test_never_writes(self):
        def count():
            c = sqlite3.connect(self.path)
            try:
                return c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
            finally:
                c.close()
        before = count()
        build_state(self.path, {})
        self.assertEqual(before, count())

    def test_http_api_and_read_only(self):
        server = make_server(self.path, {"ollama_model": "m"}, port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            data = json.load(urllib.request.urlopen(base + "/api/state"))
            self.assertEqual(data["counters"]["watched_files"], 2)
            self.assertIn(b"Aegis", urllib.request.urlopen(base + "/").read())
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(urllib.request.Request(base + "/api/state", data=b"x", method="POST"))
            self.assertEqual(cm.exception.code, 405)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
