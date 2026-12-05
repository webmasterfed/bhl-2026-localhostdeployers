"""Small helpers: time, hashing, paths, Windows-safe file reads/writes."""
from __future__ import annotations

import hashlib
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Temp files from atomic_write end with this; the watcher always ignores them.
TEMP_SUFFIX = ".sensing.tmp"


def now_iso() -> str:
    """ISO 8601 UTC with Z, seconds precision: 2026-12-05T15:02:11Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rel_posix(path: Path, root: Path) -> str:
    """Path relative to root with forward slashes (CONTRACTS §3)."""
    return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()


def normalize_rel(path: str, protected_dir: Path) -> str:
    """Turn what a user or LLM typed into a protected_dir-relative posix path.

    Accepts backslashes, a leading ./, an absolute path inside protected_dir,
    or a repo-relative path such as demo/protected/ssh/authorized_keys.
    """
    p = str(path).strip().strip("\"'").replace("\\", "/")
    root = Path(protected_dir).resolve()
    candidate = Path(p)
    if candidate.is_absolute():
        try:
            return rel_posix(candidate, root)
        except ValueError:
            return p
    while p.startswith("./"):
        p = p[2:]
    prefix = root.name + "/"
    idx = p.find(prefix)
    if idx != -1 and (idx == 0 or p[idx - 1] == "/"):
        p = p[idx + len(prefix):]
    return p.strip("/")


_UNSAFE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def safe_name(rel: str, max_len: int = 120) -> str:
    """Flatten a relative path into one safe file name: ssh/authorized_keys -> ssh__authorized_keys."""
    flat = rel.replace("\\", "/").replace("/", "__")
    flat = _UNSAFE.sub("_", flat)
    return flat[-max_len:] or "file"


def display_path(path: Path) -> str:
    """Repo-relative posix path if possible (for logs and audit), else the absolute path."""
    from contracts.config import REPO_ROOT

    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def read_bytes_retry(path: Path, tries: int = 10, delay: float = 0.1) -> bytes:
    """Read a file, retrying while another process holds it (Windows sharing violations).

    FileNotFoundError is raised at once; PermissionError only after all tries.
    """
    last: Exception | None = None
    for _ in range(tries):
        try:
            return Path(path).read_bytes()
        except FileNotFoundError:
            raise
        except (PermissionError, OSError) as e:  # locked by an editor / AV scanner
            last = e
            time.sleep(delay)
    assert last is not None
    raise last


def atomic_write(path: Path, data: bytes, tries: int = 20, delay: float = 0.1) -> None:
    """Write via temp file + os.replace, so readers never see half a file.

    On Windows os.replace fails while another process has the target open, so retry.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}{TEMP_SUFFIX}")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        last: Exception | None = None
        for _ in range(tries):
            try:
                os.replace(tmp, path)
                return
            except PermissionError as e:
                last = e
                time.sleep(delay)
        assert last is not None
        raise last
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def remove_retry(path: Path, tries: int = 20, delay: float = 0.1) -> None:
    """Delete a file if it exists, retrying on Windows locks."""
    last: Exception | None = None
    for _ in range(tries):
        try:
            Path(path).unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError as e:
            last = e
            time.sleep(delay)
    assert last is not None
    raise last
