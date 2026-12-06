"""Incident report from the audit log: what changed, what the agent decided, what the
operator approved, what was done. Markdown, readable without the app.

    python -m sensing.export_audit                      # everything -> data/reports/audit_<ts>.md
    python -m sensing.export_audit --since-minutes 30   # only the last 30 minutes
    python -m sensing.export_audit --change chg_12 --out -   # one change, print to stdout

    from sensing.export_audit import build_report       # -> str
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sensing import baseline, db, settings
from sensing.util import display_path, now_iso, parse_iso

MAX_DIFF_LINES = 40
SAME_EVENT_S = 10  # P1 and P3 may both log one permission: rows this close count once


def _ts(row: dict) -> datetime | None:
    try:
        return parse_iso(row["ts"])
    except (TypeError, ValueError):
        return None


def _md(text) -> str:
    """Make text safe for one markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _short(value, n: int = 90) -> str:
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return s if len(s) <= n else s[: n - 1] + "…"


def _change_of(details: dict) -> str | None:
    if details.get("change_id"):
        return details["change_id"]
    act = details.get("action")
    if isinstance(act, dict):
        return act.get("change_id")
    return None


def _action_label(act) -> str:
    if not isinstance(act, dict):
        return str(act or "?")
    t = act.get("type", "?")
    if t == "revert_hunks":
        return f"revert hunks {act.get('hunk_ids')}"
    return {"restore_file": "restore file from backup", "accept": "accept change",
            "ask_human": "ask a human"}.get(t, t)


def _dedupe(rows: list[dict]) -> list[dict]:
    """Drop permission rows that repeat one already kept a few seconds earlier."""
    kept, seen = [], {}
    for r in rows:
        if r["action"] in ("permission_requested", "permission_answered"):
            d = r["details"]
            key = (r["action"], d.get("request_id"), _change_of(d), d.get("answer"),
                   json.dumps(d.get("action"), sort_keys=True))
            ts = _ts(r)
            prev = seen.get(key)
            if prev is not None and ts is not None and abs((ts - prev).total_seconds()) <= SAME_EVENT_S:
                continue
            seen[key] = ts
        kept.append(r)
    return kept


def _describe(r: dict) -> str:
    """One line saying what an audit row means."""
    d, a = r["details"], r["action"]
    if a == "change_detected":
        extra = " **looks encrypted**" if d.get("looks_encrypted") else ""
        upd = " (updated pending)" if d.get("updated_pending") else ""
        return f"{d.get('kind')} `{d.get('path')}`, {d.get('hunks')} hunk(s){extra}{upd}"
    if a == "verdict_saved":
        bad = "" if d.get("valid", True) else f" (invalid: {_short(d.get('validation_errors'), 60)})"
        return f"**{d.get('verdict')}** for {d.get('change_id')}{bad}"
    if a == "permission_requested":
        return f"asked operator: {_action_label(d.get('action'))} ({d.get('request_id')})"
    if a == "permission_answered":
        return f"operator **{d.get('answer')}**: {_action_label(d.get('action'))} ({d.get('request_id')})"
    if a == "hunks_reverted":
        gone = ", file deleted" if d.get("file_deleted") else ""
        return f"reverted hunks {d.get('hunk_ids')} in `{d.get('path')}`{gone}"
    if a == "file_restored":
        gone = " (file deleted: it did not exist before)" if d.get("file_deleted") else ""
        return f"restored `{d.get('path')}` from {d.get('restored_from')}{gone}"
    if a == "change_accepted":
        return f"accepted {d.get('change_id')} as the new known-good `{d.get('path')}`"
    if a == "backup_created":
        what = d.get("backup_id") or display_path(d.get("path") or "")
        return f"{d.get('kind')} backup ({d.get('reason')}): {_short(what, 60)}"
    if a == "llm_called":
        return (f"{d.get('model')} step {d.get('step')}: {d.get('latency_ms')} ms, "
                f"{d.get('prompt_tokens')}+{d.get('completion_tokens')} tokens")
    if a == "tool_called":
        ok = "ok" if d.get("ok") else "FAILED"
        return f"{d.get('tool')}({_short(d.get('args'), 50)}) {ok}"
    return _short(d)


def _diff_block(ev: dict) -> list[str]:
    if ev.get("looks_encrypted") or ev.get("is_binary"):
        return [f"_No text diff: binary content, entropy {ev.get('entropy_before')} → "
                f"{ev.get('entropy_after')} bits/byte._", ""]
    lines, n = ["```diff"], 0
    for h in ev.get("hunks") or []:
        lines.append(f"{h.get('header', '@@')}  (hunk {h.get('hunk_id')})")
        for ln in h.get("lines") or []:
            if n >= MAX_DIFF_LINES:
                break
            lines.append(f"{ln.get('op', ' ')}{ln.get('text', '')}")
            n += 1
    if n >= MAX_DIFF_LINES or ev.get("diff_truncated"):
        lines.append("… (diff shortened)")
    lines += ["```", ""]
    return lines


def _verdict_block(v: dict) -> list[str]:
    out = [f"**Verdict {v.get('verdict_id')}: {v.get('verdict')}** "
           f"(confidence {v.get('confidence')}) → recommended: {_action_label(v.get('recommended_action'))}", ""]
    if v.get("reason"):
        out += [f"> {v['reason']}", ""]
    for e in v.get("evidence") or []:
        out.append(f"- Evidence, hunk {e.get('hunk_id')}: `{_short(e.get('text', ''), 100)}`")
    if v.get("decided_by"):
        score = v.get("classifier_score")
        out.append(f"- Decided by: {v['decided_by']}" + (f" (classifier score {score})" if score is not None else ""))
    for s in v.get("sources") or []:
        tid = f" ({s['technique_id']})" if s.get("technique_id") else ""
        out.append(f"- Source: `{s.get('source_file')}` {s.get('section', '')}{tid}")
    if out[-1] != "":
        out.append("")
    return out


def build_report(since: datetime | None = None, change_ids: list[str] | None = None) -> str:
    rows = _dedupe(db.list_audit(limit=1_000_000))
    if since:
        rows = [r for r in rows if (_ts(r) or since) >= since]

    wanted = set(change_ids or [])
    by_change: dict[str, list[dict]] = {}
    for r in rows:
        cid = _change_of(r["details"])
        if cid:
            by_change.setdefault(cid, []).append(r)
    ids = sorted(wanted or by_change, key=lambda c: int(c.split("_")[-1]) if c.split("_")[-1].isdigit() else 0)
    if wanted:
        keep = {r["id"] for c in ids for r in by_change.get(c, [])}
        rows = [r for r in rows if r["id"] in keep]

    changes = [ev for ev in (db.get_change(c) for c in ids) if ev]
    counts = Counter(r["action"] for r in rows)
    answers = Counter(r["details"].get("answer") for r in rows if r["action"] == "permission_answered")
    latest = [db.get_verdicts(ev["change_id"]) for ev in changes]
    verdicts = Counter(v[-1].get("verdict") for v in latest if v)
    unjudged = sum(1 for v in latest if not v)
    verdict_text = ", ".join([f"{v} {k}" for k, v in verdicts.most_common()]
                             + ([f"{unjudged} not judged"] if unjudged else [])) or "none"
    statuses = Counter(ev["status"] for ev in changes)
    llm = [r["details"] for r in rows if r["action"] == "llm_called"]

    out = [
        "# Incident report",
        "",
        f"- Generated: {now_iso()}",
        f"- Protected folder: `{display_path(baseline.protected_dir())}` ({db.count_baseline()} files watched)",
        f"- Watcher running: {'yes' if db.watcher_alive() else 'no'}",
        f"- Window: {'since ' + since.strftime('%Y-%m-%dT%H:%M:%SZ') if since else 'everything in the log'}"
        + (f", changes {', '.join(ids)}" if wanted else ""),
        "",
        "## Summary",
        "",
        "| | |",
        "|---|---|",
        f"| Changes detected | {len(changes)} ({', '.join(f'{v} {k}' for k, v in statuses.most_common()) or 'none'}) |",
        f"| Encrypted files | {sum(1 for ev in changes if ev.get('looks_encrypted'))} |",
        f"| Verdicts | {verdict_text} |",
        f"| Operator answers | {', '.join(f'{v} {k}' for k, v in answers.most_common()) or 'none'} |",
        f"| Hunks reverted / files restored / changes accepted | {counts['hunks_reverted']} / "
        f"{counts['file_restored']} / {counts['change_accepted']} |",
        f"| LLM calls | {len(llm)}" + (f", {sum(d.get('latency_ms') or 0 for d in llm) / 1000:.1f} s in total, "
                                     f"{sum((d.get('prompt_tokens') or 0) + (d.get('completion_tokens') or 0) for d in llm)} tokens"
                                     if llm else "") + " |",
        "",
        "## Changes",
        "",
    ]
    if not changes:
        out += ["_No changes in this window._", ""]
    for ev in changes:
        cid = ev["change_id"]
        out += [f"### {cid} · `{ev['path']}` · {ev['kind']} · **{ev['status']}**", "",
                f"Detected {ev['detected_at']}, entropy {ev.get('entropy_before')} → {ev.get('entropy_after')}"
                + (", **looks encrypted**" if ev.get("looks_encrypted") else "")
                + f", {len(ev.get('hunks') or [])} hunk(s).", ""]
        out += _diff_block(ev)
        for v in db.get_verdicts(cid):
            out += _verdict_block(v)
        steps = [r for r in by_change.get(cid, []) if r["action"] not in ("change_detected", "verdict_saved")]
        if steps:
            out += [f"- {r['ts']} · {r['actor']} · {_describe(r)}" for r in steps] + [""]

    out += ["## Timeline", "", "| # | Time (UTC) | Actor | Event | Details |", "|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['id']} | {r['ts']} | {r['actor']} | {r['action']} | {_md(_describe(r))} |")
    if not rows:
        out.append("| | | | | _empty_ |")
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write an incident report from the audit log.")
    ap.add_argument("--since-minutes", type=float, help="only the last N minutes")
    ap.add_argument("--change", action="append", help="only this change (repeatable), e.g. chg_12")
    ap.add_argument("--out", help="output file, or - for stdout (default data/reports/audit_<ts>.md)")
    ap.add_argument("--config", help="config.json to use")
    args = ap.parse_args(argv)
    if args.config:
        from contracts.config import load_config
        settings.use(load_config(args.config))

    since = (datetime.now(timezone.utc) - timedelta(minutes=args.since_minutes)
             if args.since_minutes else None)
    changes = [c if c.startswith("chg_") else f"chg_{c}" for c in (args.change or [])]
    text = build_report(since, changes or None)
    if args.out == "-":
        sys.stdout.write(text)
        return 0
    if args.out:
        out = Path(args.out)
    else:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = Path(settings.get()["data_dir"]) / "reports" / f"audit_{stamp}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"report written to {display_path(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
