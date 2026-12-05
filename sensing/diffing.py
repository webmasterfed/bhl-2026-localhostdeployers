"""Pure functions: entropy, binary/compressed checks, hunk diff (CONTRACTS §3), hunk revert.

No DB, no disk. Everything here is unit-testable.

Hunks: every contiguous edit is its own hunk (one non-equal difflib opcode),
with up to 2 unchanged context lines on each side. Two edits separated by even
one unchanged line are two hunks, so they can be reverted independently.
Hunk ids are 1..N in file order and are recomputed the same way on revert.
"""
from __future__ import annotations

import difflib
import math
from collections import Counter
from functools import lru_cache
from pathlib import PurePosixPath

from sensing.util import now_iso

CONTEXT_LINES = 2
MAX_LINE_CHARS = 240          # longer lines are shown as head…tail in hunks
LINE_HEAD, LINE_TAIL = 160, 60
ELLIPSIS = "…"

# Encryption check for small files (see looks_encrypted).
MIN_ENCRYPTED_SIZE = 32
SMALL_FILE_MARGIN = 0.5       # bits/byte below what random bytes of that size score

# ---------------------------------------------------------------- entropy / type


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0..8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def is_binary(data: bytes) -> bool:
    """True if there is a NUL in the first 8 KB or the bytes are not valid UTF-8."""
    if b"\x00" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_MAGIC = (
    *_ZIP,
    b"\x1f\x8b",                 # gzip
    b"\x89PNG\r\n\x1a\n",       # png
    b"\xff\xd8\xff",             # jpeg
    b"GIF87a", b"GIF89a",        # gif
    b"%PDF",                     # pdf
    b"7z\xbc\xaf\x27\x1c",       # 7z
    b"BZh",                      # bzip2
    b"\xfd7zXZ\x00",             # xz
    b"\x28\xb5\x2f\xfd",         # zstd
    b"Rar!\x1a\x07",             # rar
)
# Compressed formats we have no magic bytes for: trust the extension.
_COMPRESSED_EXT_NO_MAGIC = {
    ".webp", ".mp3", ".mp4", ".m4a", ".mov", ".avi", ".mkv", ".ogg", ".flac",
    ".woff", ".woff2", ".heic", ".avif",
}


def is_compressed(path: str, data: bytes) -> bool:
    """Known compressed format (zip/office/gz/png/jpg/pdf/...): high entropy is normal there.

    Judged by magic bytes, so an encrypted report.docx (magic bytes gone) is NOT
    treated as compressed and can still be flagged.
    """
    if data.startswith(_MAGIC):
        return True
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True
    return PurePosixPath(path).suffix.lower() in _COMPRESSED_EXT_NO_MAGIC


@lru_cache(maxsize=8192)
def expected_random_entropy(n: int) -> float:
    """Mean Shannon entropy of n uniformly random bytes.

    Small samples score well below 8 (300 random bytes average about 7.29), which
    is why a fixed 7.5 threshold misses small encrypted files.
    Exact: E[H] = log2(n) - (256/n) * E[X log2 X], X ~ Binomial(n, 1/256).
    """
    if n <= 1:
        return 0.0
    if n > 4096:  # Miller-Madow approximation is accurate here
        return 8.0 - 255.0 / (2.0 * n * math.log(2))
    p = 1.0 / 256.0
    ratio = p / (1.0 - p)
    pmf = (1.0 - p) ** n  # P(X = 0)
    acc = 0.0
    for j in range(1, n + 1):
        pmf *= (n - j + 1) / j * ratio
        acc += pmf * j * math.log2(j)
        if j > n * p and pmf < 1e-15:
            break
    return math.log2(n) - 256.0 / n * acc


def looks_encrypted(path: str, data: bytes, threshold: float) -> bool:
    """CONTRACTS §3 rule, extended for small files.

    True when the content is not a known compressed format and either
      * entropy >= threshold (the §3 rule; needs roughly >= 450 bytes of ciphertext), or
      * the content is binary and its entropy is within SMALL_FILE_MARGIN of what
        random bytes of the same length would score (catches small encrypted files).
    Text never matches the second rule, so base64 blobs such as SSH keys are not flagged.
    """
    if len(data) < MIN_ENCRYPTED_SIZE or is_compressed(path, data):
        return False
    h = shannon_entropy(data)
    if h >= threshold:
        return True
    floor = min(threshold, expected_random_entropy(len(data)) - SMALL_FILE_MARGIN)
    return is_binary(data) and h >= floor


# ---------------------------------------------------------------- lines & hunks


def split_lines(text: str) -> list[str]:
    """Split on \\n keeping line endings (\\r\\n stays intact), so "".join() round-trips exactly."""
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def decode_lines(data: bytes) -> list[str]:
    return split_lines(data.decode("utf-8")) if data else []


def display_line(line: str) -> str:
    """Line text for a hunk: no line ending; very long lines shortened to head…tail."""
    s = line.rstrip("\n").rstrip("\r")
    if len(s) > MAX_LINE_CHARS:
        s = s[:LINE_HEAD] + ELLIPSIS + s[-LINE_TAIL:]
    return s


def _opcodes(old_lines: list[str], new_lines: list[str]) -> list[tuple]:
    return difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes()


def count_hunks(old_lines: list[str], new_lines: list[str]) -> int:
    return sum(1 for op in _opcodes(old_lines, new_lines) if op[0] != "equal")


def make_hunks(old_text: str, new_text: str, context: int = CONTEXT_LINES,
               max_lines: int = 200) -> tuple[list[dict], bool]:
    """Diff two texts into §3 hunks. Returns (hunks, diff_truncated).

    Truncation keeps whole hunks while the total line count fits in max_lines
    (the first hunk is cut if it alone is too long). Hunk ids stay the same as
    in the untruncated diff.
    """
    a, b = split_lines(old_text), split_lines(new_text)
    ops = _opcodes(a, b)
    hunks: list[dict] = []
    total = 0
    truncated = False
    hunk_id = 0
    for idx, (tag, i1, i2, j1, j2) in enumerate(ops):
        if tag == "equal":
            continue
        hunk_id += 1
        if truncated:
            continue
        before = after = 0
        if idx > 0 and ops[idx - 1][0] == "equal":
            before = min(context, ops[idx - 1][2] - ops[idx - 1][1])
        if idx + 1 < len(ops) and ops[idx + 1][0] == "equal":
            after = min(context, ops[idx + 1][2] - ops[idx + 1][1])

        lines: list[dict] = []
        for k in range(i1 - before, i1):
            lines.append({"op": " ", "new_line_no": j1 - (i1 - k) + 1, "old_line_no": k + 1, "text": display_line(a[k])})
        for k in range(i1, i2):
            lines.append({"op": "-", "new_line_no": None, "old_line_no": k + 1, "text": display_line(a[k])})
        for k in range(j1, j2):
            lines.append({"op": "+", "new_line_no": k + 1, "old_line_no": None, "text": display_line(b[k])})
        for k in range(i2, i2 + after):
            lines.append({"op": " ", "new_line_no": j2 + (k - i2) + 1, "old_line_no": k + 1, "text": display_line(a[k])})

        old_len = before + (i2 - i1) + after
        new_len = before + (j2 - j1) + after
        old_start = i1 - before + (1 if old_len else 0)
        new_start = j1 - before + (1 if new_len else 0)
        header = f"@@ -{old_start},{old_len} +{new_start},{new_len} @@"

        if total + len(lines) > max_lines:
            truncated = True
            if hunks:
                continue
            lines = lines[:max_lines]
        hunks.append({"hunk_id": hunk_id, "header": header, "lines": lines})
        total += len(lines)
    return hunks, truncated


def revert_lines(old_lines: list[str], new_lines: list[str], hunk_ids) -> list[str]:
    """new_lines with the chosen hunks undone (their old lines put back); other hunks kept."""
    want = {int(h) for h in hunk_ids}
    out: list[str] = []
    hid = 0
    for tag, i1, i2, j1, j2 in _opcodes(old_lines, new_lines):
        if tag == "equal":
            out.extend(new_lines[j1:j2])
            continue
        hid += 1
        out.extend(old_lines[i1:i2] if hid in want else new_lines[j1:j2])
    return out


def _touches(a1: int, a2: int, b1: int, b2: int) -> bool:
    """Do two line ranges of the same file overlap? An empty range (a pure deletion)
    is a point that touches a range when it lies inside it or on its edge."""
    if a1 == a2 or b1 == b2:
        return b1 <= a1 <= b2 if a1 == a2 else a1 <= b1 <= a2
    return max(a1, b1) < min(a2, b2)


def rebase_hunk_ids(old_lines: list[str], base_lines: list[str], new_lines: list[str],
                    hunk_ids) -> list[int]:
    """Map hunks of old->new to the hunks of base->new that touch the same lines of new.

    Used when the baseline moved from `old` to `base` (an earlier change was accepted)
    after a change was diffed against `old`: undoing the mapped hunks against `base`
    removes what the operator chose without taking back the accepted edit.
    """
    want = {int(h) for h in hunk_ids}
    chosen = []
    hid = 0
    for tag, _i1, _i2, j1, j2 in _opcodes(old_lines, new_lines):
        if tag != "equal":
            hid += 1
            if hid in want:
                chosen.append((j1, j2))
    out = []
    hid = 0
    for tag, _i1, _i2, j1, j2 in _opcodes(base_lines, new_lines):
        if tag != "equal":
            hid += 1
            if any(_touches(j1, j2, c1, c2) for c1, c2 in chosen):
                out.append(hid)
    return out


# ---------------------------------------------------------------- change event (§3)


def build_event(path: str, kind: str, old_data: bytes, new_data: bytes, *,
                old_sha256: str | None, new_sha256: str | None,
                entropy_before: float | None, backup_id: str | None,
                threshold: float, max_diff_lines: int,
                detected_at: str | None = None) -> dict:
    """Build a §3 change event (without change_id; save_change assigns it).

    kind: "created" (old_data empty), "modified", "deleted" (new_data empty).
    is_binary is True if either side is binary: then there is no text diff.
    """
    binary = (bool(old_data) and is_binary(old_data)) or (bool(new_data) and is_binary(new_data))
    encrypted = kind != "deleted" and looks_encrypted(path, new_data, threshold)
    if binary or encrypted:
        hunks, truncated = [], False
    else:
        hunks, truncated = make_hunks(old_data.decode("utf-8"), new_data.decode("utf-8"),
                                      max_lines=max_diff_lines)
    return {
        "change_id": None,
        "path": path,
        "kind": kind,
        "detected_at": detected_at or now_iso(),
        "old_sha256": old_sha256,
        "new_sha256": new_sha256,
        "entropy_before": None if entropy_before is None else round(float(entropy_before), 2),
        "entropy_after": None if kind == "deleted" else round(shannon_entropy(new_data), 2),
        "is_binary": binary,
        "looks_encrypted": encrypted,
        "backup_id": backup_id,
        "hunks": hunks,
        "diff_truncated": truncated,
        "status": "pending",
    }
