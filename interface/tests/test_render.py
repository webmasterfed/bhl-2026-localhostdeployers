"""Run: python -m unittest discover -s interface/tests -t ."""
import unittest

from interface.render import format_action, format_source, render_alert, render_verdict, shorten

VERDICT = {
    "verdict_id": "vrd_5", "change_id": "chg_12", "verdict": "DANGEROUS", "confidence": "high",
    "reason": "Second key root@kali gives permanent access (T1098.004).",
    "evidence": [{"hunk_id": 2, "text": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDSk03vrVJUEHYF+AuT1O6xwmClOGU0o root@kali"}],
    "decided_by": "classifier", "classifier_score": 0.9312,
    "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
                 "section": "## 2. Response", "technique_id": "T1098.004"}],
    "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]},
}


class RenderTests(unittest.TestCase):
    def test_card_has_every_part(self):
        card = render_verdict(VERDICT, "ssh/authorized_keys")
        self.assertIn("### 🔴 DANGEROUS — `ssh/authorized_keys`", card)
        self.assertIn("| **Decided by** | classifier (0.93) |", card)
        self.assertIn("| **Score** | 0.93 |", card)
        self.assertIn("| **Technique** | T1098.004 |", card)
        self.assertIn("**What it means:** Second key root@kali gives permanent access (T1098.004).", card)
        self.assertIn("```\nhunk 2: ssh-rsa AAAAB3Nz… root@kali\n```", card)
        self.assertIn("- `knowledge/data/runbooks/persistence-ssh-keys.md` § 2. Response", card)
        self.assertIn("**Recommended action:** revert hunk 2", card)

    def test_same_structure_for_all_verdicts(self):
        for verdict, icon in (("SAFE", "🟢"), ("REVIEW", "🟡"), ("DANGEROUS", "🔴")):
            card = render_verdict({**VERDICT, "verdict": verdict}, "a/b.conf")
            self.assertIn(f"### {icon} {verdict} — `a/b.conf`", card)
            for part in ("**Decided by**", "**Score**", "**Technique**", "**What it means:**",
                         "**Evidence**", "**Sources**", "**Recommended action:**"):
                self.assertIn(part, card)

    def test_what_it_means_is_one_sentence(self):
        card = render_verdict({**VERDICT, "reason": "First sentence here. Second one. Third."})
        self.assertIn("**What it means:** First sentence here.\n", card)
        self.assertNotIn("Second one", card)

    def test_safe_card_quotes_the_scored_line_with_its_score(self):
        card = render_verdict({**VERDICT, "verdict": "SAFE", "classifier_score": 0.01,
                               "evidence": [{"hunk_id": 1, "text": "port: 8081", "score": 0.004}]})
        self.assertIn("hunk 1 (score 0.00): port: 8081", card)
        self.assertNotIn("Evidence:** none", card)

    def test_card_without_path_uses_change_id(self):
        self.assertIn("`chg_12`", render_verdict(VERDICT))

    def test_empty_lists(self):
        card = render_verdict({"verdict": "SAFE", "confidence": "low", "reason": "ok",
                               "recommended_action": {"type": "accept"}})
        self.assertIn("🟢", card)
        self.assertIn("**Sources:** none", card)
        self.assertIn("**Evidence:** none", card)
        self.assertIn("| **Decided by** | unknown |", card)
        self.assertIn("| **Score** | — |", card)

    def test_decided_by_agent_and_rules(self):
        agent = render_verdict({**VERDICT, "decided_by": "agent", "tool_calls": 3, "classifier_score": 0.5})
        self.assertIn("| **Decided by** | AI agent (3 tool calls) |", agent)
        self.assertIn("| **Decided by** | AI agent (1 tool call) |", render_verdict({**VERDICT, "decided_by": "agent",
                                                                               "tool_calls": 1}))
        self.assertIn("| **Decided by** | rules |", render_verdict({**VERDICT, "decided_by": "rules"}))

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
        self.assertEqual(render_alert("red", "DANGEROUS: ssh/authorized_keys"),
                         "\n🔴 **DANGEROUS** — `ssh/authorized_keys`\n\n")


if __name__ == "__main__":
    unittest.main()
