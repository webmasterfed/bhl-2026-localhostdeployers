"""Config loader fallback: contracts/config.py if present, else config.json, else CONTRACTS §2 defaults."""
from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger("brain.config")
ROOT = Path(__file__).resolve().parents[1]

DEFAULTS: dict = {
    "protected_dir": "demo/protected", "data_dir": "data", "db_path": "data/app.db",
    "backups_dir": "data/backups", "change_notes_path": "demo/change_notes.md",
    "knowledge_dir": "knowledge/data", "ignore_globs": ["*.swp", "*.tmp", "~*", ".DS_Store"],
    "batch_window_seconds": 5, "entropy_alert_threshold": 7.5, "max_diff_lines": 200,
    "ollama_url": "http://127.0.0.1:11434", "ollama_model": "qwen3.5:4b",
    "ollama_options": {"num_ctx": 8192, "num_thread": 4, "temperature": 0.2},
    "ollama_keep_alive": "10m", "max_agent_steps": 8, "auto_accept_ours": False,
    "decision_engine": "classifier", "llm_explains": True,
    "db_backup_interval_minutes": 10, "db_backup_keep": 20, "external_backup_dir": None,
}


def load_config() -> dict:
    try:
        from contracts.config import load_config as real  # type: ignore
        return {**DEFAULTS, **real()}
    except Exception:  # noqa: BLE001 - missing module or any failure -> fallback
        pass
    cfg = dict(DEFAULTS)
    path = ROOT / "config.json"
    if path.exists():
        try:
            cfg.update(json.loads(path.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001
            log.warning("could not read %s: %s", path, exc)
    return cfg
