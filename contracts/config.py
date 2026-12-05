"""Shared config loader (CONTRACTS §2). Everyone imports `load_config` from here.

    from contracts.config import load_config
    cfg = load_config()
    cfg["db_path"]        # -> absolute pathlib.Path
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

# Keys whose values are paths. They come back as absolute Path objects (or None).
PATH_KEYS = (
    "protected_dir",
    "data_dir",
    "db_path",
    "backups_dir",
    "change_notes_path",
    "knowledge_dir",
    "external_backup_dir",
)

DEFAULTS: dict[str, Any] = {
    "protected_dir": "demo/protected",
    "data_dir": "data",
    "db_path": "data/app.db",
    "backups_dir": "data/backups",
    "change_notes_path": "demo/change_notes.md",
    "knowledge_dir": "knowledge/data",
    "ignore_globs": ["*.swp", "*.tmp", "~*", ".DS_Store"],
    "batch_window_seconds": 5,
    "entropy_alert_threshold": 7.5,
    "max_diff_lines": 200,
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_model": "qwen3.5:4b",
    "ollama_options": {"num_ctx": 8192, "num_thread": 4, "temperature": 0.2},
    "ollama_keep_alive": "10m",
    "max_agent_steps": 8,
    "auto_accept_ours": False,
    "decision_engine": "classifier",
    "llm_explains": True,
    "db_backup_interval_minutes": 10,
    "db_backup_keep": 20,
    "external_backup_dir": None,
}


def load_config(path: str | os.PathLike | None = None) -> dict:
    """Read config.json and return it as a dict.

    Which file: `path` if given, else $APP_CONFIG, else <repo root>/config.json.
    Missing keys fall back to DEFAULTS. Relative paths are resolved against the
    folder that holds config.json (the repo root), so every value in PATH_KEYS
    is an absolute pathlib.Path, or None when unset.
    """
    explicit = path or os.environ.get("APP_CONFIG")
    cfg_path = Path(explicit) if explicit else REPO_ROOT / "config.json"
    cfg_path = cfg_path.expanduser().resolve()

    data: dict[str, Any] = json.loads(json.dumps(DEFAULTS))  # deep copy
    if cfg_path.exists():
        with open(cfg_path, encoding="utf-8") as f:
            data.update(json.load(f))
    elif explicit:
        raise FileNotFoundError(f"config file not found: {cfg_path}")

    base = cfg_path.parent
    for key in PATH_KEYS:
        value = data.get(key)
        if value in (None, ""):
            data[key] = None
            continue
        p = Path(value).expanduser()
        data[key] = p if p.is_absolute() else (base / p).resolve()
    return data
