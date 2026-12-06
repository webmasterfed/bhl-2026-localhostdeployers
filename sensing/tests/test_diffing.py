import gzip
import os
import random
import statistics

from sensing.diffing import (build_event, expected_random_entropy, is_binary, looks_encrypted,
                             make_hunks, rebase_hunk_ids, revert_lines, shannon_entropy,
                             split_lines)

ENGLISH = ("The operator noticed that several configuration files changed during the night. "
           "Nobody on the team announced these edits in the change notes, so they need a review. ") * 20


def test_entropy_random_high():
    assert shannon_entropy(os.urandom(65536)) > 7.9


def test_entropy_english_low():
    assert shannon_entropy(ENGLISH.encode()) < 5


def test_entropy_empty():
    assert shannon_entropy(b"") == 0.0


def test_is_binary():
    assert not is_binary("zażółć gęślą jaźń\n".encode())
    assert is_binary(b"abc\x00def")
    assert is_binary(b"\xff\xfe\xfa invalid utf8")


def test_expected_random_entropy_matches_simulation():
    rng = random.Random(7)
    for n in (64, 300, 1000):
        sim = statistics.mean(shannon_entropy(rng.randbytes(n)) for _ in range(300))
        assert abs(expected_random_entropy(n) - sim) < 0.03


def test_large_encrypted_file_flagged():
    assert looks_encrypted("report.txt", os.urandom(4096), 7.5)


def test_small_encrypted_file_flagged():
    # 300 random bytes average ~7.29 bits/byte: below 7.5, still must be caught
    data = os.urandom(300)
    assert shannon_entropy(data) < 7.5
    assert looks_encrypted("finance/budget.csv", data, 7.5)


def test_text_and_keys_not_flagged():
    assert not looks_encrypted("notes.txt", ENGLISH.encode(), 7.5)
    import base64
    keys = "\n".join(f"ssh-rsa {base64.b64encode(os.urandom(270)).decode()} u{i}@h" for i in range(5))
    assert not looks_encrypted("ssh/authorized_keys", keys.encode(), 7.5)


def test_tiny_file_not_flagged():
    assert not looks_encrypted("x.bin", os.urandom(16), 7.5)


def test_compressed_not_flagged_but_encrypted_docx_is():
    gz = gzip.compress(os.urandom(4096))
    assert not looks_encrypted("archive.gz", gz, 7.5)
    # a .docx whose zip header is gone is not a real docx any more
    assert looks_encrypted("report.docx", os.urandom(4096), 7.5)


def _ops(hunk):
    return [(l["op"], l["text"]) for l in hunk["lines"]]


def test_hunk_line_added():
    hunks, trunc = make_hunks("a\nb\nc\n", "a\nb\nNEW\nc\n")
    assert not trunc and len(hunks) == 1
    h = hunks[0]
    assert h["hunk_id"] == 1
    assert ("+", "NEW") in _ops(h)
    plus = [l for l in h["lines"] if l["op"] == "+"][0]
    assert plus["new_line_no"] == 3 and plus["old_line_no"] is None
    assert h["header"] == "@@ -1,3 +1,4 @@"


def test_hunk_line_removed():
    hunks, _ = make_hunks("a\nb\nc\nd\n", "a\nc\nd\n")
    assert len(hunks) == 1
    minus = [l for l in hunks[0]["lines"] if l["op"] == "-"]
    assert minus == [{"op": "-", "new_line_no": None, "old_line_no": 2, "text": "b"}]


def test_two_separate_edits_two_hunks():
    old = "".join(f"line{i}\n" for i in range(1, 21))
    new = old.replace("line3\n", "line3 changed\n").replace("line15\n", "line15 changed\n")
    hunks, _ = make_hunks(old, new)
    assert [h["hunk_id"] for h in hunks] == [1, 2]


def test_edits_one_line_apart_are_still_two_hunks():
    hunks, _ = make_hunks("a\nb\nc\n", "A\nb\nC\n")
    assert len(hunks) == 2


def test_context_at_most_two_lines_each_side():
    old = "".join(f"l{i}\n" for i in range(10))
    new = old.replace("l5\n", "X\n")
    (h,), _ = make_hunks(old, new)
    ctx = [l for l in h["lines"] if l["op"] == " "]
    assert len(ctx) == 4


def test_created_and_deleted_headers():
    assert make_hunks("", "x\ny\n")[0][0]["header"] == "@@ -0,0 +1,2 @@"
    assert make_hunks("x\ny\n", "")[0][0]["header"] == "@@ -1,2 +0,0 @@"


def test_revert_one_of_two_hunks_keeps_other():
    old = "".join(f"line{i}\n" for i in range(1, 21))
    new = old.replace("line3\n", "LEGIT\n") + "EVIL\n"
    out = "".join(revert_lines(split_lines(old), split_lines(new), [2]))
    assert "LEGIT" in out and "EVIL" not in out
    out1 = "".join(revert_lines(split_lines(old), split_lines(new), [1]))
    assert "LEGIT" not in out1 and "EVIL" in out1
    assert "".join(revert_lines(split_lines(old), split_lines(new), [1, 2])) == old


def test_rebase_hunk_ids():
    L = lambda s: [c + "\n" for c in s]  # noqa: E731  one line per letter
    old, base = L("abcdef"), L("aLbcdef")          # accepted: L after a
    new = L("aLbcdeEf")                             # attacker: E after e
    assert rebase_hunk_ids(old, base, new, [1]) == []   # hunk 1 = L only (accepted)
    assert rebase_hunk_ids(old, base, new, [2]) == [1]  # hunk 2 = E
    adjacent = L("aLEbcdef")                        # E right after L: one hunk old->new
    assert rebase_hunk_ids(old, base, adjacent, [1]) == [1]
    assert revert_lines(base, adjacent, [1]) == base
    gone = L("aLbcdf")                              # attacker deleted e
    assert rebase_hunk_ids(old, base, gone, [2]) == [1]


def test_crlf_round_trip():
    old = "a\r\nb\r\nc\r\n"
    new = "a\r\nB\r\nc\r\n"
    hunks, _ = make_hunks(old, new)
    assert all("\r" not in l["text"] for l in hunks[0]["lines"])
    assert "".join(revert_lines(split_lines(old), split_lines(new), [1])) == old


def test_no_trailing_newline_round_trip():
    old, new = "a\nb", "a\nb\nc"
    assert "".join(revert_lines(split_lines(old), split_lines(new), [1])) == old


def test_long_line_shortened():
    line = "ssh-rsa " + "A" * 600 + " root@kali"
    (h,), _ = make_hunks("", line + "\n")
    text = h["lines"][0]["text"]
    assert len(text) < 260 and text.startswith("ssh-rsa AAAA") and text.endswith("root@kali")


def test_truncation_keeps_whole_hunks():
    old = "".join(f"l{i}\n" for i in range(100))
    new = "".join(f"l{i}\n" if i % 10 else f"X{i}\n" for i in range(100))
    hunks, trunc = make_hunks(old, new, max_lines=12)
    assert trunc
    assert sum(len(h["lines"]) for h in hunks) <= 12
    assert [h["hunk_id"] for h in hunks] == list(range(1, len(hunks) + 1))


def test_build_event_encrypted_has_no_hunks():
    old = b"department,q1\nops,1\n" * 10
    ev = build_event("f.csv", "modified", old, os.urandom(len(old)), old_sha256="a", new_sha256="b",
                     entropy_before=shannon_entropy(old), backup_id="bkp_1",
                     threshold=7.5, max_diff_lines=200)
    assert ev["looks_encrypted"] and ev["is_binary"] and ev["hunks"] == []
    assert ev["status"] == "pending" and ev["entropy_after"] > ev["entropy_before"]


def test_build_event_deleted():
    ev = build_event("a.txt", "deleted", b"x\ny\n", b"", old_sha256="a", new_sha256=None,
                     entropy_before=1.0, backup_id="bkp_1", threshold=7.5, max_diff_lines=200)
    assert ev["entropy_after"] is None and not ev["looks_encrypted"]
    assert [l["op"] for l in ev["hunks"][0]["lines"]] == ["-", "-"]
