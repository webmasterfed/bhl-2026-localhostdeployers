"""Build the offline knowledge index (SQLite FTS5) from MITRE ATT&CK + own runbooks.

Usage (from repo root):
    python -m knowledge.build_index --download   # once, while online: fetch MITRE JSON, then build
    python -m knowledge.build_index              # offline: rebuild from local files

Inputs:  knowledge/data/enterprise-attack.json  (MITRE ATT&CK Enterprise, STIX 2.1)
         knowledge/data/runbooks/*.md
Output:  knowledge/data/index.db

Adding knowledge = drop a new .md into runbooks/ (same heading structure) and rebuild.
"""
from __future__ import annotations

import argparse
import html
import json
import logging
import re
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("knowledge.build_index")

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "knowledge" / "data"
MITRE_JSON = DATA_DIR / "enterprise-attack.json"
RUNBOOK_DIR = DATA_DIR / "runbooks"
INDEX_DB = DATA_DIR / "index.db"
MITRE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
             "master/enterprise-attack/enterprise-attack.json")

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE docs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,              -- 'runbook' | 'mitre'
    technique_id TEXT,
    title TEXT NOT NULL,
    section TEXT NOT NULL,
    text TEXT NOT NULL,
    source_file TEXT NOT NULL
);
CREATE VIRTUAL TABLE docs_fts USING fts5(
    title, text, content='docs', content_rowid='id', tokenize='porter unicode61'
);
CREATE TABLE techniques (
    technique_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    mitigations_json TEXT NOT NULL,
    source_file TEXT NOT NULL,
    section TEXT NOT NULL
);
CREATE TABLE aliases (old_id TEXT PRIMARY KEY, new_id TEXT NOT NULL);  -- revoked ID -> replacement
"""


def rel(p: Path) -> str:
    return p.resolve().relative_to(REPO_ROOT).as_posix()


def clean_text(s: str) -> str:
    """Strip STIX citation markers, markdown links and HTML tags; collapse whitespace."""
    s = re.sub(r"\(Citation:[^)]*\)", "", s or "")
    s = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", s)
    s = re.sub(r"</?(?:code|br|b|i|p|em|strong|li|ul|ol|sup|sub)\s*/?>", "", s, flags=re.I)
    s = html.unescape(s).replace("`", "")
    return re.sub(r"\s+", " ", s).strip()


def download_mitre(url: str = MITRE_URL, dest: Path = MITRE_JSON) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".json.part")
    log.info("downloading %s", url)
    with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    json.loads(tmp.read_text(encoding="utf-8"))  # must parse before we replace the old file
    tmp.replace(dest)
    log.info("saved %s (%.1f MB)", dest, dest.stat().st_size / 1e6)


def _active(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def _attack_id(o: dict) -> str | None:
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def parse_mitre(path: Path) -> tuple[list[dict], str, dict[str, str]]:
    """Return technique dicts, the ATT&CK version string and {revoked_id: replacement_id}."""
    bundle = json.loads(path.read_text(encoding="utf-8"))
    objs = bundle.get("objects", [])
    version = "unknown"
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version", version)

    patterns = {o["id"]: o for o in objs if o.get("type") == "attack-pattern" and _active(o)}
    mitigations = {o["id"]: o for o in objs if o.get("type") == "course-of-action" and _active(o)}
    base_names = {}
    for o in patterns.values():
        tid = _attack_id(o)
        if tid and "." not in tid:
            base_names[tid] = o.get("name", "")

    mit_by_pattern: dict[str, list[str]] = {}
    for o in objs:
        if (o.get("type") == "relationship" and o.get("relationship_type") == "mitigates"
                and _active(o) and o.get("source_ref") in mitigations
                and o.get("target_ref") in patterns):
            m = mitigations[o["source_ref"]]
            mid = _attack_id(m) or ""
            how = clean_text(o.get("description", "")) or clean_text(m.get("description", ""))
            if len(how) > 300:
                how = how[:297].rsplit(" ", 1)[0] + "..."
            mit_by_pattern.setdefault(o["target_ref"], []).append(f"{mid} {m.get('name', '')}: {how}".strip())

    out = []
    for sid, o in patterns.items():
        tid = _attack_id(o)
        if not tid:
            continue
        name = o.get("name", "")
        if "." in tid:
            parent = base_names.get(tid.split(".")[0])
            if parent:
                name = f"{parent}: {name}"
        out.append({
            "technique_id": tid,
            "name": name,
            "description": clean_text(o.get("description", "")),
            "mitigations": sorted(set(mit_by_pattern.get(sid, []))),
        })
    out.sort(key=lambda t: t["technique_id"])

    # Revoked techniques (e.g. T1562.001 -> T1685 in ATT&CK v20): keep a map so old IDs still resolve.
    all_patterns = {o["id"]: o for o in objs if o.get("type") == "attack-pattern"}
    aliases: dict[str, str] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            old, new = all_patterns.get(o.get("source_ref")), all_patterns.get(o.get("target_ref"))
            if old and new and _attack_id(old) and _attack_id(new):
                aliases[_attack_id(old)] = _attack_id(new)
    return out, version, aliases


def parse_runbook(path: Path) -> list[dict]:
    """Split a runbook into sections by '## ' headings. Intro text becomes section '# <title>'."""
    lines = path.read_text(encoding="utf-8").splitlines()
    title = path.stem
    technique_id = None
    sections: list[tuple[str, list[str]]] = []
    current_head, current = None, []
    for line in lines:
        if line.startswith("# ") and current_head is None and not sections and title == path.stem:
            title = line[2:].strip()
            current_head = f"# {title}"
            continue
        m = re.match(r"^technique_id:\s*(\S+)", line)
        if m and technique_id is None:
            technique_id = m.group(1) if m.group(1).lower() not in ("null", "none", "-") else None
            continue
        if line.startswith("## "):
            if current_head is not None:
                sections.append((current_head, current))
            current_head, current = line.strip(), []
            continue
        current.append(line)
    if current_head is not None:
        sections.append((current_head, current))

    rows = []
    for head, body in sections:
        text = "\n".join(body).strip()
        if not text:
            continue
        rows.append({"kind": "runbook", "technique_id": technique_id, "title": title,
                     "section": head, "text": text, "source_file": rel(path)})
    return rows


def build(db_path: Path = INDEX_DB, mitre_path: Path = MITRE_JSON, runbook_dir: Path = RUNBOOK_DIR) -> dict:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".db.tmp")
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(tmp)
    con.executescript(SCHEMA)

    rows: list[dict] = []
    for p in sorted(runbook_dir.glob("*.md")):
        rows.extend(parse_runbook(p))
    n_runbook_rows = len(rows)

    version, n_tech = "not downloaded", 0
    if mitre_path.exists():
        techniques, version, aliases = parse_mitre(mitre_path)
        con.executemany("INSERT OR REPLACE INTO aliases VALUES (?,?)", sorted(aliases.items()))
        src = rel(mitre_path)
        for t in techniques:
            section = f"{t['technique_id']} {t['name']}"
            con.execute("INSERT INTO techniques VALUES (?,?,?,?,?,?)",
                        (t["technique_id"], t["name"], t["description"],
                         json.dumps(t["mitigations"], ensure_ascii=False), src, section))
            mit_text = " ".join(t["mitigations"])
            rows.append({"kind": "mitre", "technique_id": t["technique_id"], "title": t["name"],
                         "section": section, "text": (t["description"] + "\n" + mit_text).strip(),
                         "source_file": src})
        n_tech = len(techniques)
    else:
        log.warning("%s missing: index has runbooks only (run with --download while online)", mitre_path)

    for r in rows:
        cur = con.execute(
            "INSERT INTO docs (kind, technique_id, title, section, text, source_file) VALUES (?,?,?,?,?,?)",
            (r["kind"], r["technique_id"], r["title"], r["section"], r["text"], r["source_file"]))
        con.execute("INSERT INTO docs_fts (rowid, title, text) VALUES (?,?,?)",
                    (cur.lastrowid, r["title"], r["text"]))
    stats = {"mitre_version": version, "techniques": n_tech, "runbook_sections": n_runbook_rows,
             "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    con.executemany("INSERT INTO meta VALUES (?,?)", [(k, str(v)) for k, v in stats.items()])
    con.commit()
    con.execute("VACUUM")
    con.close()
    tmp.replace(db_path)
    return stats


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--download", action="store_true", help="download MITRE ATT&CK JSON first (needs network)")
    ap.add_argument("--url", default=MITRE_URL)
    args = ap.parse_args(argv)
    try:
        if args.download:
            download_mitre(args.url)
        stats = build()
    except Exception as e:  # CLI: report and fail cleanly
        log.error("build failed: %s", e)
        return 1
    log.info("index built: %s -> %s", stats, INDEX_DB)
    return 0


if __name__ == "__main__":
    sys.exit(main())
