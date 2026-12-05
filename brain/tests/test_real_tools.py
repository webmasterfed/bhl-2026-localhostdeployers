"""Brain against the REAL sensing + knowledge modules (scripted LLM). Skipped if they are not importable."""
import asyncio
import json
from datetime import datetime
from pathlib import Path

import pytest

pytest.importorskip("sensing.tools")
pytest.importorskip("knowledge.tools")

from contracts.config import load_config  # noqa: E402
from knowledge import tools as ktools  # noqa: E402
from sensing import actions, db, settings  # noqa: E402
from sensing.watcher import Watcher  # noqa: E402

from brain.api import Brain  # noqa: E402
from brain.backend import load_backend  # noqa: E402
from brain.registry import Registry  # noqa: E402
from brain.tests.fakes import ScriptedLLM, call, reply  # noqa: E402

KEYS = ("# Deploy host - authorized keys\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMarek marek@workstation\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICIci ci@build-server\n# --- service accounts ---\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINas backup@nas\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMon monitoring@zabbix\n"
        "# revoked keys are removed, do not comment them out\n# last audit: 2026-11-20\n# end of file\n")
ANIA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAnia ania@backup"
EVIL = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDevil root@kali"


@pytest.fixture
def env(tmp_path, monkeypatch):
    (tmp_path / "protected").mkdir()
    f = tmp_path / "config.json"
    f.write_text(json.dumps({"protected_dir": "protected", "data_dir": "data", "db_path": "data/app.db",
                             "backups_dir": "data/backups", "batch_window_seconds": 5,
                             "db_backup_interval_minutes": 0, "db_backup_keep": 3}), encoding="utf-8")
    cfg = load_config(f)
    settings.use(cfg)
    protected = Path(cfg["protected_dir"])
    notes = tmp_path / "notes.md"
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    notes.write_text(f"{now} | Ania | ssh/authorized_keys | added backup user key\n"
                     f"{now} | Marek | app/config.yaml | changed web port to 8080 because of firewall issue\n",
                     encoding="utf-8")
    monkeypatch.setattr(ktools, "_notes_path", lambda: notes)

    def write(rel, data):
        p = protected / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)

    write("ssh/authorized_keys", KEYS)
    write("app/config.yaml", "server:\n  port: 80\n  host: 0.0.0.0\n")
    write("finance/q3.csv", "dept,q1,q2\n" + "ops,1,2\neng,3,4\n" * 30)
    w = Watcher(cfg, mode="poll")
    w.setup()
    yield SimpleEnv(cfg, protected, w, write)
    settings.use(None)


class SimpleEnv:
    def __init__(self, cfg, protected, w, write):
        self.cfg, self.protected, self.w, self.write = cfg, protected, w, write


class Harness:
    def __init__(self, answers):
        self.events, self.requests, self.answers = [], [], list(answers)

    async def emit(self, e):
        self.events.append(e)

    async def ask(self, req):
        self.requests.append(req)
        return self.answers.pop(0)


def real_brain(llm, env):
    be = load_backend("real")
    assert set(be.real_parts) == {"sensing.db", "sensing.actions", "sensing.tools", "knowledge.tools"}, be.real_parts
    return Brain({**env.cfg, "max_agent_steps": 8}, llm=llm, registry=Registry(env.cfg, be))


def verdict_args(change, **kw):
    return {**kw}


def test_ssh_theirs_end_to_end_with_real_tools(env):
    new = KEYS.replace("# --- service accounts ---\n", f"# --- service accounts ---\n{ANIA}\n") + EVIL + "\n"
    env.write("ssh/authorized_keys", new)
    cid = env.w.process_path("ssh/authorized_keys")
    assert cid
    src = ktools.search_playbooks(query="ssh authorized_keys key persistence")["results"][0]
    v = dict(verdict="THEIRS", confidence="high", reason="root@kali key is not in any note.",
             evidence=[{"hunk_id": 2, "text": EVIL}], matched_note_ids=["note_2"],
             sources=[{"source_file": src["source_file"], "section": src["section"],
                       "technique_id": src["technique_id"]}],
             recommended_action={"type": "revert_hunks", "hunk_ids": [2]})
    notes = ktools.get_change_notes(path="ssh/authorized_keys")["notes"]
    v["matched_note_ids"] = [notes[0]["note_id"]]
    llm = ScriptedLLM(reply(call("submit_verdict", **v)))
    h = Harness(["approved"])
    brain = real_brain(llm, env)
    # the changes must be claimed first like the watcher loop does
    assert asyncio.run(brain.handle_prompt("s", f"judge {cid}", h.emit, h.ask)) == "end_turn"
    req = h.requests[0]
    assert "root@kali" in req["old_text"] and "root@kali" not in req["new_text"] and "ania@backup" in req["new_text"]
    on_disk = (env.protected / "ssh/authorized_keys").read_text()
    assert "root@kali" not in on_disk and "ania@backup" in on_disk
    assert db.get_change(cid)["status"] == "reverted"
    audit = [a["action"] for a in db.list_audit()]
    assert audit.count("hunks_reverted") == 1, audit          # no duplicate audit rows
    assert audit.count("verdict_saved") == 1 and audit.count("tool_called") >= 3
    saved = db.get_verdicts(cid)[0]
    assert saved["verdict"] == "THEIRS" and saved["verdict_id"].startswith("vrd_")


def test_encrypted_restore_with_real_tools(env):
    env.write("finance/q3.csv", bytes(range(256)) * 40)
    cid = env.w.process_path("finance/q3.csv")
    assert db.get_change(cid)["looks_encrypted"]
    h = Harness(["approved"])
    brain = real_brain(ScriptedLLM(), env)
    asyncio.run(brain.handle_prompt("s", f"judge {cid}", h.emit, h.ask))
    assert h.requests[0]["action"]["type"] == "restore_file"
    assert (env.protected / "finance/q3.csv").read_text().startswith("dept,q1,q2")
    assert db.get_change(cid)["status"] == "reverted"
    v = db.get_verdicts(cid)[0]
    assert v["verdict"] == "THEIRS" and v["sources"] and v["sources"][0]["technique_id"].startswith("T1486")


def test_ours_accept_real(env):
    env.write("app/config.yaml", "server:\n  port: 8080\n  host: 0.0.0.0\n")
    cid = env.w.process_path("app/config.yaml")
    ours = dict(verdict="OURS", confidence="high", reason="note matches",
                evidence=[{"hunk_id": 1, "text": "  port: 8080"}],
                matched_note_ids=[ktools.get_change_notes(path="app/config.yaml")["notes"][0]["note_id"]],
                sources=[], recommended_action={"type": "accept"})
    h = Harness(["approved"])
    brain = real_brain(ScriptedLLM(reply(call("submit_verdict", **ours))), env)
    asyncio.run(brain.handle_prompt("s", f"is {cid} ours?", h.emit, h.ask))
    assert db.get_change(cid)["status"] == "accepted"


def test_watch_picks_up_stuck_processing_after_restart(env):
    env.write("app/config.yaml", "server:\n  port: 8080\n  host: 0.0.0.0\n")
    cid = env.w.process_path("app/config.yaml")
    db.claim_pending(5)                      # a previous run claimed it, then crashed
    assert db.get_change(cid)["status"] == "processing"
    ours = dict(verdict="UNEXPLAINED", confidence="low", reason="x", evidence=[], matched_note_ids=[],
                sources=[], recommended_action={"type": "ask_human"})

    async def go():
        brain = real_brain(ScriptedLLM(reply(call("submit_verdict", **ours))), env)
        brain.poll_seconds = 0.05
        h, ev = Harness(["rejected"] * 3), asyncio.Event()
        t = asyncio.create_task(brain.watch("s", h.emit, h.ask, ev))
        await asyncio.sleep(0.6)
        ev.set()
        await asyncio.wait_for(t, 3)
        return h
    h = asyncio.run(go())
    assert any(e["type"] == "alert" for e in h.events)
    assert db.get_change(cid)["status"] == "judged"
