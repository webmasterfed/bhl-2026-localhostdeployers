"""Automatic DB backups (P2 Step 6b).

backup_db(reason) copies data/app.db with SQLite's online backup API (safe while
both processes use it) to data/backups/db/app_<UTC timestamp>_<reason>.db,
keeps the newest `db_backup_keep`, and mirrors to `external_backup_dir`
(e.g. a USB stick) when it is set and present.

Called every `db_backup_interval_minutes` by the watcher and before every
revert / restore / accept by sensing.actions.
"""
from __future__ import annotations

import logging
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from sensing import db, settings
from sensing.util import display_path

log = logging.getLogger(__name__)


def _timestamp() -> str:
    now = datetime.now(timezone.utc)
    return f"{now:%Y%m%dT%H%M%S}{now.microsecond // 1000:03d}Z"


def _prune(folder: Path, keep: int) -> None:
    files = sorted(folder.glob("app_*.db"))  # timestamp in the name sorts chronologically
    for old in files[:-keep] if keep > 0 else []:
        try:
            old.unlink()
        except OSError as e:
            log.warning("cannot delete old DB backup %s: %s", old, e)


def _mirror_external(db_backup: Path, keep: int) -> None:
    ext = settings.get().get("external_backup_dir")
    if not ext:
        return
    ext = Path(ext)
    if not ext.exists():
        log.warning("external_backup_dir %s is not available; skipping external copy", ext)
        return
    try:
        (ext / "db").mkdir(parents=True, exist_ok=True)
        shutil.copy2(db_backup, ext / "db" / db_backup.name)
        _prune(ext / "db", keep)
        src_files = Path(settings.get()["backups_dir"]) / "files"
        if src_files.exists():
            (ext / "files").mkdir(parents=True, exist_ok=True)
            for f in src_files.iterdir():  # file backups are immutable: copy only new ones
                target = ext / "files" / f.name
                if f.is_file() and not target.exists():
                    shutil.copy2(f, target)
    except OSError as e:
        log.warning("external backup to %s failed: %s", ext, e)


def backup_db(reason: str, actor: str = "watcher") -> Path | None:
    """Back up the database. Never raises; returns the backup path or None on failure.

    reason: "periodic" | "before_revert" | "accept"
    """
    cfg = settings.get()
    folder = Path(cfg["backups_dir"]) / "db"
    keep = int(cfg.get("db_backup_keep", 20))
    try:
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / f"app_{_timestamp()}_{reason}.db"
        src = db.connect()
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        _prune(folder, keep)
        _mirror_external(target, keep)
    except Exception:
        log.exception("DB backup failed (reason=%s)", reason)
        return None
    db.audit(actor, "backup_created", {"kind": "db", "path": display_path(target), "reason": reason})
    return target
