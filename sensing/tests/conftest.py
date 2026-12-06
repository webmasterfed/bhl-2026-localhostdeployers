import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from contracts.config import load_config  # noqa: E402
from sensing import settings  # noqa: E402


@pytest.fixture
def cfg(tmp_path):
    """Isolated config: protected dir, DB and backups all under tmp_path."""
    (tmp_path / "protected").mkdir()
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps({
        "protected_dir": "protected",
        "data_dir": "data",
        "db_path": "data/app.db",
        "backups_dir": "data/backups",
        "batch_window_seconds": 5,
        "db_backup_interval_minutes": 0,
        "db_backup_keep": 3,
    }), encoding="utf-8")
    c = load_config(cfg_file)
    settings.use(c)
    yield c
    settings.use(None)


@pytest.fixture
def protected(cfg) -> Path:
    return Path(cfg["protected_dir"])


def write(protected: Path, rel: str, data) -> Path:
    p = protected / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return p
