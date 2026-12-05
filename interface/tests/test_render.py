"""Run: python -m unittest discover -s interface/tests -t ."""
import unittest

from interface.render import format_action, format_source, render_alert, render_verdict, shorten

VERDICT = {
    "verdict_id": "vrd_5", "change_id": "chg_12", "verdict": "THEIRS", "confidence": "high",
    "reason": "Second key root@kali is not in any note.",
    "evidence": [{"hunk_id": 2, "text": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDSk03vrVJUEHYF+AuT1O6xwmClOGU0o root@kali"}],
    "matched_note_ids": ["note_2"],
    "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
                 "section": "## 2. Response", "technique_id": "T1098.004"}],
    "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]},
}


class RenderTests(unittest.TestCase):
    def test_card_has_every_line(self):
        card = render_verdict(VERDICT, "ssh/authorized_keys")
        self.assertIn("🔴 **THEIRS** · high confidence — `ssh/authorized_keys`", card)
        self.assertIn("**Reason:** Second key root@kali", card)
        self.assertIn("hunk 2 · `ssh-rsa AAAAB3Nz… root@kali`", card)
        self.assertIn("persistence-ssh-keys.md § 2. Response · T1098.004", card)
        self.assertIn("**Matched notes:** note_2", card)
        self.assertIn("**Recommended:** revert hunk 2", card)

    def test_card_without_path_uses_change_id(self):
        self.assertIn("`chg_12`", render_verdict(VERDICT))

    def test_empty_lists(self):
        card = render_verdict({"verdict": "OURS", "confidence": "low", "reason": "ok",
                               "recommended_action": {"type": "accept"}})
        self.assertIn("🟢", card)
        self.assertIn("**Sources:** none", card)
        self.assertIn("**Matched notes:** none", card)

    def test_shorten(self):
        self.assertEqual(shorten("port: 8080"), "port: 8080")
        self.assertLessEqual(len(shorten("x" * 200)), 60)

    def test_actions(self):
        self.assertEqual(format_action({"type": "revert_hunks", "hunk_ids": [1, 3]}), "revert hunks 1, 3")
        self.assertEqual(format_action({"type": "ask_human"}), "review manually")
        self.assertEqual(format_action(None), "none")

    def test_source_without_technique(self):
        self.assertEqual(format_source({"source_file": "a.md", "section": "## 1. Intro", "technique_id": None}),
                         "a.md § 1. Intro")

    def test_alert(self):
        self.assertEqual(render_alert("red", "THEIRS: ssh/authorized_keys"),
                         "\n🔴 **THEIRS** — `ssh/authorized_keys`\n\n")


if __name__ == "__main__":
    unittest.main()
