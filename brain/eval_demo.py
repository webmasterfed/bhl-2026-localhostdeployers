"""Real end-to-end demo evaluation: watcher + real agent (ACP over stdio) + real Ollama model.

    venv/Scripts/python.exe -m brain.eval_demo                 # the five core cases (a-e)
    venv/Scripts/python.exe -m brain.eval_demo --steps 1 2 3   # any scenario steps
    venv/Scripts/python.exe -m brain.eval_demo --all           # every scenario step

Per case: stop the watcher, reset demo files + data/app.db, start the watcher (baseline = clean files),
apply the scenario step, wait for the watcher to record the change(s), then start `run_agent.py`
(AGENT_BRAIN=real) like Air does, send "judge all pending", approve every permission request, and compare
verdict / decided_by / what happened to the file with knowledge/scenario/expected.json.
Writes brain/eval_results.md. Needs Ollama running (start_ollama.ps1).
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

# An isolated workspace (own protected folder, DB and backups under data/eval/): the evaluation never touches
# demo/ or data/app.db, so a watcher or Air session you have open is left alone.
WORK = ROOT / "data" / "eval"
WORK.mkdir(parents=True, exist_ok=True)
_base = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
_base.update(protected_dir=str(WORK / "protected"), data_dir=str(WORK), db_path=str(WORK / "app.db"),
             backups_dir=str(WORK / "backups"), change_notes_path=str(WORK / "change_notes.md"),
             knowledge_dir=str(ROOT / "knowledge" / "data"), external_backup_dir=None)
(WORK / "config.json").write_text(json.dumps(_base, indent=2), encoding="utf-8")
os.environ["APP_CONFIG"] = str(WORK / "config.json")

from interface.test_client import FakeAir  # noqa: E402
from knowledge.scenario import run_demo  # noqa: E402

CORE = {"a": 3, "b": 1, "c": 7, "d": 9, "e": 10}
EXPECTED = json.loads((ROOT / "knowledge" / "scenario" / "expected.json").read_text(encoding="utf-8"))
STEPS = {s["step"]: s for s in EXPECTED["steps"]}
PY = sys.executable
DB_FILES = [WORK / f"app.db{ext}" for ext in ("", "-wal", "-shm")]


def sh_watcher_start() -> subprocess.Popen:
    log = open(WORK / "watcher.log", "ab")
    return subprocess.Popen([PY, "-m", "sensing.watcher"], cwd=ROOT, stdout=log, stderr=log)


def sh_watcher_stop(p: subprocess.Popen | None) -> None:
    if p and p.poll() is None:                 # the venv launcher spawns the real python: kill the whole tree
        subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
        with contextlib.suppress(subprocess.TimeoutExpired):
            p.wait(10)
    with contextlib.suppress(Exception):
        from sensing import db
        db.close_all()
    time.sleep(1)


def reset_world() -> None:
    for f in DB_FILES:
        with contextlib.suppress(FileNotFoundError):
            f.unlink()
    shutil.rmtree(WORK / "backups", ignore_errors=True)
    with contextlib.redirect_stdout(io.StringIO()):
        run_demo.reset()


def wait_for(cond, timeout: float, what: str):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = cond()
        if v:
            return v
        time.sleep(0.5)
    raise TimeoutError(what)


def pending_changes() -> list[dict]:
    from sensing import db
    db.close_all()
    return db.list_changes(None, 50)


async def run_agent(prompt: str, timeout: float) -> tuple[str, float]:
    env = dict(os.environ, AGENT_BRAIN="real", PYTHONUTF8="1")
    proc = await asyncio.create_subprocess_exec(
        PY, str(ROOT / "run_agent.py"), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, env=env, cwd=str(ROOT))
    air = FakeAir(proc, "approve")
    buf = io.StringIO()
    t0 = time.time()
    with contextlib.redirect_stdout(buf):
        reader = asyncio.ensure_future(air.read_loop())
        await air.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
        new = await air.call("session/new", {"cwd": str(ROOT), "mcpServers": []})
        sid = new["result"]["sessionId"]
        await asyncio.wait_for(air.call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": prompt}]}),
                               timeout=timeout)
        proc.stdin.close()
        await proc.wait()
        reader.cancel()
    return buf.getvalue(), time.time() - t0


def file_effect_ok(step: dict, verdict: dict | None) -> tuple[bool, str]:
    """Did the approved action leave the file in the state the ground truth wants?"""
    path = run_demo.PROTECTED / step["path"]
    base = run_demo.BASELINE_DIR / step["path"]
    action = (verdict or {}).get("recommended_action", {}).get("type")
    exp = step["expected_action"]
    if exp == "restore_file":
        ok = path.read_bytes() == base.read_bytes()
        return ok, "file restored to baseline" if ok else "file NOT restored"
    if exp == "accept" and (verdict or {}).get("verdict") == "REVIEW":
        return True, "REVIEW: left to the operator (approved revert applied)"
    text = path.read_text(encoding="utf-8")
    if exp == "accept":
        ok = path.read_bytes() != base.read_bytes()
        return ok, "change kept" if ok else "change was reverted"
    if exp == "revert_hunks":
        gone = [x for x in step["revert_lines_containing"] if x in text]
        lost = [x for x in step.get("keep_lines_containing", []) if x not in text]
        ok = not gone and not lost
        return ok, ("bad hunk reverted" + (", harmless hunk kept" if step.get("keep_lines_containing") else "")
                    if ok else f"still present: {gone}; wrongly removed: {lost}")
    return True, f"action {action}"


def pct(v) -> str:
    return "-" if v is None else f"{v:.3f}"


async def run_case(label: str, n: int) -> dict:
    step = STEPS[n]
    row = {"case": label, "step": n, "what": f"{step['actor']}: {step['path']}", "expected": step["expected_verdict"],
           "acceptable": step["acceptable_verdicts"], "exp_by": step.get("expected_decided_by"), "error": None}
    watcher = None
    try:
        reset_world()
        watcher = sh_watcher_start()
        from sensing import db
        wait_for(lambda: (db.close_all(), db.watcher_alive())[1], 30, "watcher heartbeat")
        time.sleep(2)
        with contextlib.redirect_stdout(io.StringIO()):
            run_demo.run_step(n)
        want = 1 + (1 if step.get("also") else 0)
        wait_for(lambda: len(pending_changes()) >= want, 40, "watcher to record the change")
        time.sleep(3)                       # let the watcher finish updating in place
        n_changes = len(pending_changes())
        out, secs = await run_agent("judge all pending", timeout=900)
        row["seconds"] = round(secs, 1)
        db.close_all()
        changes = db.list_changes(None, 50)
        main = next(c for c in changes if c["path"] == step["path"])
        verdicts = db.get_verdicts(main["change_id"])
        v = verdicts[-1] if verdicts else None
        audit = [a for a in db.list_audit(2000) if a["actor"] == "agent"]
        row["changes"] = n_changes
        row["actual"] = v["verdict"] if v else "-"
        row["decided_by"] = v.get("decided_by") if v else "-"
        row["score"] = v.get("classifier_score") if v else None
        row["agent_tool_calls"] = v.get("tool_calls") if v else None
        row["tools"] = [a["details"].get("tool") for a in audit if a["action"] == "tool_called"
                        and a["details"].get("tool") not in ("get_change", "classify_change")]
        saved = [a for a in audit if a["action"] == "verdict_saved"
                 and a["details"].get("change_id") == main["change_id"]]
        row["valid"] = bool(saved) and saved[-1]["details"].get("valid", False)
        row["llm_calls"] = sum(1 for a in audit if a["action"] == "llm_called")
        row["action"] = (v or {}).get("recommended_action")
        eff_ok, eff = file_effect_ok(step, v)
        row["effect"] = eff
        row["correct"] = bool(v) and row["actual"] in step["acceptable_verdicts"] and eff_ok and \
            (not row["exp_by"] or row["decided_by"] == row["exp_by"])
        row["reason"] = (v or {}).get("reason", "")
        row["transcript"] = out
    except Exception as exc:  # noqa: BLE001
        row.update(error=f"{type(exc).__name__}: {exc}", correct=False)
    finally:
        sh_watcher_stop(watcher)
    return row


def write_results(rows: list[dict], path: Path) -> None:
    lines = [
        "# Demo evaluation: real model, real watcher, real ACP agent",
        "",
        f"Run: {datetime.now().strftime('%Y-%m-%d %H:%M')}. Hardware: i5-11300H, GTX 1650 4 GB, `qwen3.5:4b` via Ollama "
        "(~43% CPU / 57% GPU). Each case: files and DB reset, watcher started, scenario step applied, "
        "`run_agent.py` (AGENT_BRAIN=real) asked to \"judge all pending\", every permission approved. "
        "Reproduce with `venv/Scripts/python.exe -m brain.eval_demo`.",
        "",
        "| case | step | what | expected | actual | decided_by | classifier score | agent tool calls | valid? | seconds | file after approval | correct? |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        exp = "/".join(r["acceptable"]) + (f" ({r['exp_by']})" if r.get("exp_by") else "")
        if r.get("error"):
            lines.append(f"| {r['case']} | {r['step']} | {r['what']} | {exp} | ERROR | - | - | - | - | - | {r['error']} | NO |")
            continue
        atc = r["agent_tool_calls"] if r["agent_tool_calls"] is not None else "-"
        lines.append(f"| {r['case']} | {r['step']} | {r['what']} | {exp} | {r['actual']} | {r['decided_by']} | "
                     f"{pct(r['score'])} | {atc} | {'yes' if r['valid'] else 'NO'} | {r['seconds']} | {r['effect']} | "
                     f"{'yes' if r['correct'] else 'NO'} |")
    lines += ["", "## Details", ""]
    for r in rows:
        if r.get("error"):
            continue
        lines += [f"### {r['case']} (step {r['step']}): {r['actual']} by {r['decided_by']}",
                  f"- reason: {r['reason']}", f"- action: `{json.dumps(r['action'])}`",
                  f"- tools after classify (agent + code): {', '.join(r['tools']) or 'none'}; LLM calls: {r['llm_calls']}", ""]
    lines += ["`seconds` = the whole agent run for that case (process start, every change judged, approvals), "
              "model already warm."]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", type=int, nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "brain" / "eval_results.md"))
    a = ap.parse_args()
    if a.all:
        cases = [(chr(ord("a") + i) if False else f"step {n}", n) for i, n in enumerate(sorted(STEPS))]
        inv = {v: k for k, v in CORE.items()}
        cases = [(f"{inv[n]}) step {n}" if n in inv else f"step {n}", n) for n in sorted(STEPS)]
    elif a.steps:
        inv = {v: k for k, v in CORE.items()}
        cases = [(f"{inv[n]}) step {n}" if n in inv else f"step {n}", n) for n in a.steps]
    else:
        cases = [(f"{k}) step {n}", n) for k, n in CORE.items()]
    rows = []
    for label, n in cases:
        print(f"== {label}", flush=True)
        r = asyncio.run(run_case(label, n))
        print(f"   {r.get('actual')} by {r.get('decided_by')}  correct={r['correct']}  {r.get('seconds')}s  "
              f"{r.get('effect') or r.get('error')}", flush=True)
        rows.append(r)
    write_results(rows, Path(a.out))
    (ROOT / "data" / "logs" / "eval_demo_transcripts.txt").write_text(
        "\n\n".join(f"===== {r['case']}\n{r.get('transcript', r.get('error'))}" for r in rows), encoding="utf-8")
    return 0 if all(r["correct"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
