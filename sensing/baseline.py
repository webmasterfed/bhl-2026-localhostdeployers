"""Known-good state: file backups (the vault) and the baseline table.

A backup is taken only of known-good content: the initial snapshot, an accepted
change, and the result of a revert. Backups are never overwritten (bkp_<n>).
"""
from __future__ import annotations

import fnmatch
import logging
import os
from pathlib import Path
from typing import Iterator

from sensing import db, settings
from sensing.diffing import shannon_entropy
from sensing.util import TEMP_SUFFIX, display_path, safe_name, sha256_bytes

log = logging.getLogger(__name__)

# Always ignored, whatever config.json says (our own atomic-write temp files).
_INTERNAL_IGNORES = (f"*{TEMP_SUFFIX}",)


def protected_dir() -> Path:
    return Path(settings.get()["protected_dir"])


def files_backup_dir() -> Path:
    return Path(settings.get()["backups_dir"]) / "files"


def is_ignored(rel: str) -> bool:
    """Match ignore_globs against the file name and the relative path."""
    name = rel.rsplit("/", 1)[-1]
    globs = list(settings.get().get("ignore_globs") or []) + list(_INTERNAL_IGNORES)
    return any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g) for g in globs)


def iter_protected_files() -> Iterator[tuple[str, Path]]:
    """(relative posix path, absolute path) of every watched file. Symlinks are skipped."""
    root = protected_dir()
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if not is_ignored(rel):
                yield rel, p


def backup_bytes(rel: str, data: bytes) -> str:
    """Store content in the vault and return its new backup_id."""
    backup_id = db.new_backup_id()
    stored = f"files/{backup_id}_{safe_name(rel)}"
    target = Path(settings.get()["backups_dir"]) / stored
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    db.insert_backup(backup_id, rel, sha256_bytes(data), stored)
    return backup_id


def read_backup(backup_id: str, verify: bool = True) -> bytes:
    """Content of a backup. With verify, raises ValueError if the stored bytes were tampered with."""
    row = db.get_backup(backup_id)
    if row is None:
        raise KeyError(f"unknown backup {backup_id}")
    data = (Path(settings.get()["backups_dir"]) / row["stored_path"]).read_bytes()
    if verify and sha256_bytes(data) != row["sha256"]:
        raise ValueError(f"backup {backup_id} is corrupted (hash mismatch)")
    return data


SNAPSHOT_MAX_BYTES = 50 * 1024 * 1024


def snapshots_dir() -> Path:
    return Path(settings.get()["backups_dir"]) / "snapshots"


def save_snapshot(data: bytes) -> str | None:
    """Keep the content of a detected change, named by its sha256 (not known-good).

    accept_change needs it when the file changed again after detection. Returns the
    sha256, or None if the content is too big or cannot be stored. Never raises.
    """
    sha = sha256_bytes(data)
    if len(data) > SNAPSHOT_MAX_BYTES:
        return None
    target = snapshots_dir() / sha
    try:
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{sha}{TEMP_SUFFIX}")
            tmp.write_bytes(data)
            os.replace(tmp, target)
        return sha
    except OSError as e:
        log.warning("cannot store snapshot %s: %s", sha[:12], e)
        return None


def read_snapshot(sha: str | None) -> bytes | None:
    """Content saved by save_snapshot, or None if missing or tampered with."""
    if not sha:
        return None
    try:
        data = (snapshots_dir() / sha).read_bytes()
    except OSError:
        return None
    return data if sha256_bytes(data) == sha else None


def record_known_good(rel: str, data: bytes) -> tuple[str, str]:
    """Make `data` the baseline of `rel` (new backup unless the baseline already has this hash).

    Returns (backup_id, sha256).
    """
    sha = sha256_bytes(data)
    current = db.get_baseline(rel)
    if current and current["sha256"] == sha and db.get_backup(current["backup_id"]):
        return current["backup_id"], sha
    backup_id = backup_bytes(rel, data)
    db.set_baseline(rel, sha, backup_id, shannon_entropy(data))
    return backup_id, sha


def snapshot(force: bool = False) -> dict:
    """Back up every protected file that has no baseline yet (or all of them with force).

    Returns {"added": n, "kept": m}. Used on the first watcher start and by --rebaseline.
    """
    from sensing.util import read_bytes_retry

    added = kept = 0
    for rel, p in iter_protected_files():
        if not force and db.get_baseline(rel):
            kept += 1
            continue
        try:
            data = read_bytes_retry(p)
        except OSError as e:
            log.warning("snapshot: cannot read %s: %s", rel, e)
            continue
        record_known_good(rel, data)
        added += 1
    if added:
        db.audit("watcher", "backup_created", {
            "kind": "file", "path": display_path(protected_dir()), "reason": "initial", "count": added,
        })
    return {"added": added, "kept": kept}
