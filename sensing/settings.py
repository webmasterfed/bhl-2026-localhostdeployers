"""The config this process uses. Loaded once from config.json; tests swap it with `use()`."""
from __future__ import annotations

from contracts.config import load_config

_cfg: dict | None = None


def get() -> dict:
    global _cfg
    if _cfg is None:
        _cfg = load_config()
    return _cfg


def use(cfg: dict | None) -> None:
    """Switch to another config (None = reload config.json on next use). Closes open DB connections."""
    global _cfg
    _cfg = cfg
    from sensing import db

    db.close_all()
