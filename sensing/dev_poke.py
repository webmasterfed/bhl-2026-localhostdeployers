"""Trigger change events by hand (for P2/P3 testing; P4 owns the real demo script).

    python -m sensing.dev_poke seed                    # create sample files if missing
    python -m sensing.dev_poke add-key                 # append an attacker key to ssh/authorized_keys
    python -m sensing.dev_poke append <path> <text>    # append one line
    python -m sensing.dev_poke replace <path> <old> <new>
    python -m sensing.dev_poke encrypt <path>          # overwrite with random-looking raw bytes
    python -m sensing.dev_poke create <path> <text>
    python -m sensing.dev_poke delete <path>
    python -m sensing.dev_poke status                  # get_status + the last 10 changes

Paths are relative to protected_dir (demo/protected).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from sensing import baseline


def _fake_key(seed: str, n: int) -> str:
    """Deterministic base64 that looks like SSH key material (not a real key)."""
    raw = b"".join(hashlib.sha256(f"{seed}-{i}".encode()).digest() for i in range(n // 32 + 1))
    return base64.b64encode(raw[:n]).decode()


ED25519_PREFIX = "AAAAC3NzaC1lZDI1NTE5AAAAI"
RSA_PREFIX = "AAAAB3NzaC1yc2EAAAADAQABAAABgQ"

AUTHORIZED_KEYS_BASE = (
    "# authorized_keys for user 'ops' - managed by the infra team\n"
    "# --- admins ---\n"
    f"ssh-ed25519 {ED25519_PREFIX}{_fake_key('marek', 32)} marek@laptop\n"
    f"ssh-ed25519 {ED25519_PREFIX}{_fake_key('jump', 32)} ops@jumphost\n"
    "# --- backup users ---\n"
    "# --- end of managed keys ---\n"
)
ANIA_KEY = f"ssh-ed25519 {ED25519_PREFIX}{_fake_key('ania', 32)} ania@backup"
ATTACKER_KEY = f"ssh-rsa {RSA_PREFIX}{_fake_key('kali', 270)} root@kali"

CONFIG_YAML_BASE = """\
# app/config.yaml - web application settings
server:
  host: 0.0.0.0
  port: 80
  workers: 4
  timeout_seconds: 30

logging:
  level: info
  file: /var/log/app/app.log
  rotate_days: 14

database:
  host: 10.0.0.12
  port: 5432
  name: appdb
  user: app
  pool_size: 10

security:
  allowed_origins:
    - https://intranet.example.local
  admin_ips:
    - 10.0.0.0/24
  debug: false
"""

BUDGET_CSV_BASE = """\
department,q1,q2,q3,q4,owner
operations,12000,11800,12500,13100,Marek
engineering,48000,47500,49900,51200,Ania
sales,22000,23400,21800,25100,Tomek
support,9000,9100,9400,9800,Ola
facilities,7000,6900,7200,7400,Marek
total,98000,98700,100800,106600,
"""

SEED_FILES = {
    "ssh/authorized_keys": AUTHORIZED_KEYS_BASE,
    "app/config.yaml": CONFIG_YAML_BASE,
    "finance/budget_2026.csv": BUDGET_CSV_BASE,
}


def _p(rel: str) -> Path:
    return baseline.protected_dir() / rel


def seed() -> None:
    for rel, text in SEED_FILES.items():
        p = _p(rel)
        if p.exists():
            print(f"exists  {rel}")
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
        print(f"created {rel}")


def append(rel: str, text: str) -> None:
    p = _p(rel)
    data = p.read_bytes() if p.exists() else b""
    if data and not data.endswith(b"\n"):
        data += b"\n"
    p.write_bytes(data + text.encode("utf-8") + b"\n")
    print(f"appended 1 line to {rel}")


def replace(rel: str, old: str, new: str) -> None:
    p = _p(rel)
    text = p.read_bytes().decode("utf-8")
    if old not in text:
        sys.exit(f"{old!r} not found in {rel}")
    p.write_bytes(text.replace(old, new, 1).encode("utf-8"))
    print(f"replaced in {rel}")


def encrypt(rel: str) -> None:
    """XOR with a random keystream: raw ciphertext bytes, same length (no base64)."""
    p = _p(rel)
    data = p.read_bytes()
    key = os.urandom(len(data))
    p.write_bytes(bytes(a ^ b for a, b in zip(data, key)))
    print(f"encrypted {rel} ({len(data)} bytes)")


def status() -> None:
    from sensing import db
    from sensing.tools import get_status

    print(json.dumps(get_status(), indent=2))
    for c in db.list_changes(None, 10, newest_first=True):
        enc = " ENCRYPTED?" if c["looks_encrypted"] else ""
        print(f"{c['change_id']:>8}  {c['status']:<10} {c['kind']:<8} {c['path']}  "
              f"hunks={len(c['hunks'])}{enc}")


def main(argv: list[str]) -> None:
    if not argv:
        sys.exit(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "seed":
        seed()
    elif cmd == "add-key":
        append("ssh/authorized_keys", ATTACKER_KEY)
    elif cmd == "append" and len(args) == 2:
        append(*args)
    elif cmd == "replace" and len(args) == 3:
        replace(*args)
    elif cmd == "encrypt" and len(args) == 1:
        encrypt(args[0])
    elif cmd == "create" and len(args) == 2:
        _p(args[0]).parent.mkdir(parents=True, exist_ok=True)
        _p(args[0]).write_bytes(args[1].encode("utf-8") + b"\n")
        print(f"created {args[0]}")
    elif cmd == "delete" and len(args) == 1:
        _p(args[0]).unlink()
        print(f"deleted {args[0]}")
    elif cmd == "status":
        status()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
