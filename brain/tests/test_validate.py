import copy

from brain.validate import forced_unexplained, validate_verdict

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
NOTES = {"note_2"}

GOOD = {
    "verdict": "THEIRS", "confidence": "high", "reason": "unexplained key",
    "evidence": [{"hunk_id": 2, "text": KALI}],
    "matched_note_ids": ["note_2"],
    "sources": [{"source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
                 "section": "## 2. Response", "technique_id": "T1098.004"}],
    "recommended_action": {"type": "revert_hunks", "hunk_ids": [2]},
}


def check(v):
    return validate_verdict(v, CHANGE, SOURCES, NOTES)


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


def test_fake_source():
    errs = check(mod(sources=[{"source_file": "knowledge/data/made-up.md", "section": "## 1"}]))
    assert any("not returned" in e for e in errs)


def test_fake_note():
    errs = check(mod(matched_note_ids=["note_99"]))
    assert any("note_99" in e for e in errs)


def test_bad_hunk_id():
    errs = check(mod(recommended_action={"type": "revert_hunks", "hunk_ids": [7]}))
    assert any("do not exist" in e for e in errs)


def test_revert_needs_hunks():
    assert check(mod(recommended_action={"type": "revert_hunks", "hunk_ids": []}))


def test_theirs_without_source():
    errs = check(mod(sources=[]))
    assert any("THEIRS requires" in e for e in errs)


def test_ours_without_note():
    errs = check(mod(verdict="OURS", matched_note_ids=[], sources=[],
                     recommended_action={"type": "accept"}))
    assert any("OURS requires" in e for e in errs)


def test_ours_with_note_ok():
    assert check(mod(verdict="OURS", sources=[], recommended_action={"type": "accept"})) == []


def test_bad_enums():
    errs = check(mod(verdict="MAYBE", confidence="sure", recommended_action={"type": "nuke"}))
    assert len(errs) >= 3


def test_forced_unexplained_shape():
    f = forced_unexplained("chg_1", ["x"])
    assert f["verdict"] == "UNEXPLAINED" and f["recommended_action"] == {"type": "ask_human"}
