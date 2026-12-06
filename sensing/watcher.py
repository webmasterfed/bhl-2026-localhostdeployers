"""Process A: the always-on watcher. No LLM.

    python -m sensing.watcher                 # watchdog events + 10 s safety rescan
    python -m sensing.watcher --poll          # stat polling every 1 s (if watchdog misbehaves)
    python -m sensing.watcher --rebaseline    # take the current files as known-good again

First start: every protected file is backed up and becomes the baseline.
Later starts keep the baseline and report whatever changed while the watcher was off.

For each changed path (after it has been quiet for 1 s, or at most
batch_window_seconds after its first event):
  * hash equals the baseline   -> ignored (this covers our own reverts)
  * same content as the last open change -> ignored (duplicate event)
  * last change for the path still 'pending' -> that change is updated in place
  * otherwise                  -> new change event (CONTRACTS §3) + audit change_detected
"""
from __future__ import annotations

import argparse
import logging
import sys
import threading
import time
from pathlib import Path

from sensing import baseline, db, settings
from sensing.backup import backup_db
from sensing.diffing import build_event
from sensing.util import read_bytes_retry, rel_posix, sha256_bytes

log = logging.getLogger("sensing.watcher")

QUIET_SECONDS = 1.0          # a path is processed after this long without new events...
POLL_INTERVAL_S = 1.0        # --poll mode: stat every file this often
SAFETY_SCAN_S = 10.0         # watchdog mode: stat rescan in case an event was missed
HEARTBEAT_S = 5.0
LOOP_TICK_S = 0.25


class Watcher:
    def __init__(self, cfg: dict | None = None, mode: str = "auto"):
        self.cfg = cfg or settings.get()
        self.root = Path(self.cfg["protected_dir"])
        window = float(self.cfg.get("batch_window_seconds", 5))
        self.quiet_s = min(QUIET_SECONDS, window)
        self.max_wait_s = max(window, self.quiet_s)  # ...or this long after its first event
        self.threshold = float(self.cfg["entropy_alert_threshold"])
        self.max_diff_lines = int(self.cfg["max_diff_lines"])
        self.mode = mode  # "auto" | "watchdog" | "poll"
        self._dirty: dict[str, list[float]] = {}  # rel -> [first_seen, last_seen]
        self._lock = threading.Lock()
        self._stats: dict[str, tuple[int, int]] = {}
        self._scan_requested = threading.Event()
        self._stop = threading.Event()
        self._observer = None

    # ------------------------------------------------------------ event intake

    def mark_dirty(self, rel: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            entry = self._dirty.get(rel)
            if entry:
                entry[1] = now
            else:
                self._dirty[rel] = [now, now]

    def mark_abs(self, abs_path: str | Path) -> None:
        try:
            rel = rel_posix(Path(abs_path), self.root)
        except ValueError:
            return
        if rel and not baseline.is_ignored(rel):
            self.mark_dirty(rel)

    def request_scan(self) -> None:
        self._scan_requested.set()

    def take_due(self, now: float | None = None) -> list[str]:
        now = time.monotonic() if now is None else now
        with self._lock:
            due = [rel for rel, (first, last) in self._dirty.items()
                   if now - last >= self.quiet_s or now - first >= self.max_wait_s]
            for rel in due:
                del self._dirty[rel]
        return sorted(due)

    def _stat_all(self) -> dict[str, tuple[int, int]]:
        out = {}
        for rel, p in baseline.iter_protected_files():
            try:
                st = p.stat()
            except OSError:
                continue
            out[rel] = (st.st_mtime_ns, st.st_size)
        return out

    def scan(self) -> None:
        """Compare (mtime, size) of every file with the last scan; mark differences dirty."""
        new = self._stat_all()
        for rel in set(new) | set(self._stats):
            if new.get(rel) != self._stats.get(rel):
                self.mark_dirty(rel)
        self._stats = new

    # ------------------------------------------------------------ core

    def process_path(self, rel: str) -> str | None:
        """Turn the current state of one path into a change event. Returns the change_id or None."""
        abs_path = self.root / rel
        base = db.get_baseline(rel)
        try:
            data: bytes | None = read_bytes_retry(abs_path) if abs_path.is_file() else None
        except FileNotFoundError:
            data = None
        except OSError as e:
            log.warning("cannot read %s yet (%s); will retry", rel, e)
            self.mark_dirty(rel)
            return None

        if data is None:
            if base is None:
                return None  # a file we never knew came and went
            kind, new_sha = "deleted", None
        else:
            new_sha = sha256_bytes(data)
            if base and base["sha256"] == new_sha:
                stale = db.latest_change_for_path(rel, ("pending",))
                if stale:  # edited and put back before anyone judged it
                    db.set_change_status(stale["change_id"], "reverted")
                    log.info("%s is back to its baseline; closed %s", rel, stale["change_id"])
                return None
            kind = "modified" if base else "created"

        latest = db.latest_change_for_path(rel, db.OPEN_STATUSES)
        if latest and latest["kind"] == kind and latest["new_sha256"] == new_sha:
            return None  # already reported this exact content

        old_data = b""
        if base:
            try:
                old_data = baseline.read_backup(base["backup_id"])
            except Exception as e:
                log.error("backup %s for %s unreadable (%s); diffing against empty file",
                          base["backup_id"], rel, e)

        event = build_event(
            rel, kind, old_data, data or b"",
            old_sha256=base["sha256"] if base else None,
            new_sha256=new_sha,
            entropy_before=base["entropy"] if base else None,
            backup_id=base["backup_id"] if base else None,
            threshold=self.threshold,
            max_diff_lines=self.max_diff_lines,
        )

        if data is not None:
            baseline.save_snapshot(data)  # lets accept_change bless this exact content later

        updated = False
        if latest and latest["status"] == "pending" and db.update_pending_change(latest["change_id"], event):
            change_id, updated = latest["change_id"], True
        else:
            change_id = db.save_change(event)

        db.audit("watcher", "change_detected", {
            "change_id": change_id, "path": rel, "kind": kind,
            "looks_encrypted": event["looks_encrypted"], "hunks": len(event["hunks"]),
            "updated_pending": updated,
        })
        flag = "  LOOKS ENCRYPTED" if event["looks_encrypted"] else ""
        log.warning("%s %s %s: %s (entropy %s -> %s, %d hunk(s))%s",
                    "UPDATED" if updated else "CHANGE", change_id, kind, rel,
                    event["entropy_before"], event["entropy_after"], len(event["hunks"]), flag)
        return change_id

    def reconcile_on_start(self) -> None:
        """Report everything that differs from the baseline (changes made while we were off)."""
        paths = {rel for rel, _ in baseline.iter_protected_files()}
        paths |= {b["path"] for b in db.list_baseline()}
        for rel in sorted(paths):
            if not baseline.is_ignored(rel):
                self.process_path(rel)

    # ------------------------------------------------------------ lifecycle

    def _start_observer(self) -> bool:
        if self.mode == "poll":
            return False
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            if self.mode == "watchdog":
                raise
            log.warning("watchdog not installed; using polling every %.0f s", POLL_INTERVAL_S)
            return False

        watcher = self

        class _Handler(FileSystemEventHandler):
            def on_any_event(self, event):
                if event.event_type not in ("created", "modified", "deleted", "moved", "closed"):
                    return
                if event.is_directory:
                    if event.event_type in ("created", "deleted", "moved"):
                        watcher.request_scan()
                    return
                watcher.mark_abs(event.src_path)
                dest = getattr(event, "dest_path", None)
                if dest:
                    watcher.mark_abs(dest)

        try:
            self._observer = Observer()
            self._observer.schedule(_Handler(), str(self.root), recursive=True)
            self._observer.start()
            return True
        except Exception as e:
            if self.mode == "watchdog":
                raise
            log.warning("watchdog failed to start (%s); using polling", e)
            self._observer = None
            return False

    def setup(self, rebaseline: bool = False) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        db.connect().close()  # create schema
        first_run = db.count_baseline() == 0
        if rebaseline:
            on_disk = {rel for rel, _ in baseline.iter_protected_files()}
            for b in db.list_baseline():
                if b["path"] not in on_disk:
                    db.delete_baseline(b["path"])
        if first_run or rebaseline:
            res = baseline.snapshot(force=rebaseline)
            log.info("baseline: %d file(s) backed up from %s", res["added"], self.root)
        else:
            log.info("baseline: %d file(s) known; checking for changes made while stopped",
                     db.count_baseline())
        self.reconcile_on_start()
        self._stats = self._stat_all()

    def run(self, rebaseline: bool = False) -> None:
        self.setup(rebaseline=rebaseline)
        using_events = self._start_observer()
        scan_every = SAFETY_SCAN_S if using_events else POLL_INTERVAL_S
        log.info("watching %s (%s, %d file(s)); Ctrl+C to stop",
                 self.root, "watchdog events" if using_events else "polling", db.count_baseline())

        interval_s = float(self.cfg.get("db_backup_interval_minutes", 10)) * 60
        now = time.monotonic()
        next_scan, next_hb, next_dbb = now + scan_every, now, now
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                try:
                    if self._scan_requested.is_set() or now >= next_scan:
                        self._scan_requested.clear()
                        self.scan()
                        next_scan = now + scan_every
                    for rel in self.take_due(now):
                        self.process_path(rel)
                    if now >= next_hb:
                        db.heartbeat()
                        next_hb = now + HEARTBEAT_S
                    if interval_s > 0 and now >= next_dbb:
                        backup_db("periodic", actor="watcher")
                        next_dbb = now + interval_s
                except Exception:
                    log.exception("watcher loop error (continuing)")
                self._stop.wait(LOOP_TICK_S)
        finally:
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=5)
            db.clear_heartbeat()

    def stop(self) -> None:
        self._stop.set()


def _setup_logging(cfg: dict) -> None:
    logs = Path(cfg["data_dir"]) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fh = logging.FileHandler(logs / "watcher.log", encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))
    root.addHandler(fh)
    root.addHandler(sh)
    logging.getLogger("watchdog").setLevel(logging.WARNING)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sensing.watcher", description=__doc__.split("\n\n")[0])
    ap.add_argument("--poll", action="store_true", help="stat polling every 1 s instead of watchdog events")
    ap.add_argument("--rebaseline", action="store_true", help="take current files as the new known-good state")
    ap.add_argument("--config", help="path to config.json (default: repo root)")
    ap.add_argument("--force", action="store_true", help="start even if another watcher looks alive")
    args = ap.parse_args(argv)

    if args.config:
        from contracts.config import load_config
        settings.use(load_config(args.config))
    cfg = settings.get()
    _setup_logging(cfg)

    if db.watcher_alive() and not args.force:
        log.error("another watcher is running (heartbeat < %ds old). Use --force if it crashed.",
                  db.HEARTBEAT_MAX_AGE_S)
        return 1

    watcher = Watcher(cfg, mode="poll" if args.poll else "auto")
    try:
        watcher.run(rebaseline=args.rebaseline)
    except KeyboardInterrupt:
        watcher.stop()
        log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
