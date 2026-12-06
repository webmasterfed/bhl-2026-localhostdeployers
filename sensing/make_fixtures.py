"""Regenerate contracts/fixtures/change_*.json from the real diff code.

    python -m sensing.make_fixtures

Run again whenever the §3 event format changes, so P3's mocks match real output.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from contracts.config import REPO_ROOT
from sensing.dev_poke import (ANIA_KEY, ATTACKER_KEY, AUTHORIZED_KEYS_BASE, BUDGET_CSV_BASE,
                              CONFIG_YAML_BASE)
from sensing.diffing import build_event, shannon_entropy
from sensing.util import sha256_bytes

OUT = REPO_ROOT / "contracts" / "fixtures"


def _event(change_id, path, old: bytes, new: bytes, backup_id, detected_at, status="pending"):
    ev = build_event(
        path, "modified", old, new,
        old_sha256=sha256_bytes(old), new_sha256=sha256_bytes(new),
        entropy_before=shannon_entropy(old), backup_id=backup_id,
        threshold=7.5, max_diff_lines=200, detected_at=detected_at,
    )
    ev["change_id"] = change_id
    ev["status"] = status
    return ev


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    ssh_old = AUTHORIZED_KEYS_BASE.encode()
    ssh_new = (AUTHORIZED_KEYS_BASE
               .replace("# --- backup users ---\n", f"# --- backup users ---\n{ANIA_KEY}\n")
               + ATTACKER_KEY + "\n").encode()

    cfg_old = CONFIG_YAML_BASE.encode()
    cfg_new = CONFIG_YAML_BASE.replace("port: 80\n", "port: 8080\n", 1).encode()

    csv_old = BUDGET_CSV_BASE.encode()
    rng = random.Random(1486)
    csv_new = bytes(b ^ rng.randrange(256) for b in csv_old)

    fixtures = {
        "change_config_ours.json": _event("chg_11", "app/config.yaml", cfg_old, cfg_new,
                                          "bkp_1", "2026-12-05T15:05:10Z"),
        "change_ssh_theirs.json": _event("chg_12", "ssh/authorized_keys", ssh_old, ssh_new,
                                         "bkp_2", "2026-12-05T15:14:03Z"),
        "change_encrypted.json": _event("chg_13", "finance/budget_2026.csv", csv_old, csv_new,
                                        "bkp_3", "2026-12-05T15:20:44Z"),
    }
    for name, ev in fixtures.items():
        path: Path = OUT / name
        path.write_text(json.dumps(ev, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {path.relative_to(REPO_ROOT)}: {len(ev['hunks'])} hunk(s), "
              f"looks_encrypted={ev['looks_encrypted']}, entropy {ev['entropy_before']} -> {ev['entropy_after']}")


if __name__ == "__main__":
    main()
