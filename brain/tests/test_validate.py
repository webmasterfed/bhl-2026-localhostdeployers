import copy

from brain.validate import forced_review, normalise, validate_verdict

KALI = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDexample root@kali"
ANIA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample ania@backup"

CHANGE = {
    "change_id": "chg_12", "path": "ssh/authorized_keys",
    "hunks": [
        {"hunk_id": 1, "header": "@@", "lines": [
            {"op": " ", "text": "# keys"}, {"op": "+", "text": ANIA}]},
        {"hunk_id": 2, "header": "@@", "lines": [
            {"op": " ", "text": "# end"}, {"op": "+", "text": KALI}]},
    ],
}
SOURCES = {("knowledge/data/runbooks/persistence-ssh-keys.md", "## 2. Response")}

GOOD = {
    "verdict": "DANGEROUS", "confidence": "high", "reason": "unexplained key",
    "evidence": [{"hunk_id": 2, "text": KALI}],
    "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
                 "section": "## 2. Response", "technique_id": "T1098.004"}],
    "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]},
    "decided_by": "agent", "classifier_score": 0.5,
}


def check(v, change=CHANGE, **kw):
    return validate_verdict(v, change, SOURCES, **kw)


def mod(**kw):
    v = copy.deepcopy(GOOD)
    v.update(kw)
    return v


def test_valid():
    assert check(GOOD) == []


def test_whitespace_normalised_evidence():
    assert check(mod(evidence=[{"hunk_id": 2, "text": "  " + KALI.replace(" ", "   ") + " "}])) == []


def test_fake_evidence():
    errs = check(mod(evidence=[{"hunk_id": 2, "text": "ssh-rsa AAAA… root@kali"}]))
    assert any("not found verbatim" in e for e in errs)


def test_evidence_in_wrong_hunk():
    errs = check(mod(evidence=[{"hunk_id": 1, "text": KALI}]))
    assert any("not found verbatim" in e for e in errs)


def test_evidence_hunk_must_exist():
    assert any("does not exist" in e for e in check(mod(evidence=[{"hunk_id": 9, "text": KALI}])))


def test_fake_source():
    errs = check(mod(sources=[{"source_file": "knowledge/data/made-up.md", "section": "## 1"}]))
    assert any("not returned" in e for e in errs)


def test_bad_hunk_id():
    errs = check(mod(recommended_action={"type": "revert_hunks", "hunk_ids": [7]}))
    assert any("do not exist" in e for e in errs)


def test_revert_needs_hunks():
    assert check(mod(recommended_action={"type": "revert_hunks", "hunk_ids": []}))


def test_dangerous_needs_source_and_evidence():
    assert any("DANGEROUS requires at least one source" in e for e in check(mod(sources=[])))
    assert any("DANGEROUS requires at least one evidence" in e for e in check(mod(evidence=[])))


def test_dangerous_without_hunks_needs_no_evidence():      # encrypted / binary file: nothing to quote
    nohunks = {"change_id": "chg_15", "path": "x.db", "hunks": []}
    v = mod(evidence=[], recommended_action={"type": "restore_file"}, decided_by="rules")
    assert check(v, nohunks) == []


def test_safe_from_agent_needs_evidence_but_classifier_safe_does_not():
    safe = mod(verdict="SAFE", sources=[], evidence=[], recommended_action={"type": "accept"})
    assert any("SAFE requires" in e for e in check(safe))
    assert check({**safe, "decided_by": "classifier", "classifier_score": 0.02}) == []
    assert check({**safe, "evidence": [{"hunk_id": 1, "text": ANIA}]}) == []


def test_change_notes_play_no_part():
    # a verdict carrying note ids is not an error and not needed
    assert check(mod(matched_note_ids=["note_99"])) == []


def test_bad_enums():
    errs = check(mod(verdict="OURS", confidence="sure", recommended_action={"type": "nuke"}, decided_by="oracle",
                     classifier_score=7))
    assert len(errs) >= 5


def test_forced_review_shape():
    f = forced_review("chg_1", ["x"])
    assert f["verdict"] == "REVIEW" and f["recommended_action"] == {"type": "ask_human"}
    assert f["decided_by"] == "rules" and f["classifier_score"] is None


def test_fragment_evidence_accepted_but_short_or_fake_rejected():
    assert check(mod(evidence=[{"hunk_id": 2, "text": "AAAAB3NzaC1yc2EAAAADAQABAAABgQDexample root@kali"}])) == []
    assert check(mod(evidence=[{"hunk_id": 2, "text": "root@kali"}])) == []          # 9 chars
    assert check(mod(evidence=[{"hunk_id": 2, "text": "kali"}]))                       # too short
    assert check(mod(evidence=[{"hunk_id": 1, "text": "root@kali"}]))                  # wrong hunk
    assert check(mod(evidence=[{"hunk_id": 2, "text": "root@kali2"}]))                 # not in the line


def test_normalise_worst_hunk_wins():
    v = mod(verdict="REVIEW", sources=[], recommended_action={"type": "ask_human"},
            hunk_verdicts=[{"hunk_id": 1, "verdict": "SAFE"}, {"hunk_id": 2, "verdict": "DANGEROUS"}])
    n = normalise(v, CHANGE)
    assert n["verdict"] == "DANGEROUS" and n["recommended_action"] == {"type": "revert_hunks", "hunk_ids": [2]}
    assert "hunk_verdicts" not in n
