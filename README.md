# Aegis: "Is this file change safe?"

**An offline AI agent that watches files on a machine cut off from the internet, judges every change SAFE / REVIEW / DANGEROUS with cited sources, and restores files only after the operator approves, all inside JetBrains Air.**

A small always-on watcher records every change to the protected files. A trained classifier scores each changed line; clear-cut changes are decided at once, uncertain ones go to a local LLM (Ollama, `qwen3.5:4b`) that looks things up in local runbooks and MITRE ATT&CK. Code validates every verdict (real evidence lines, real sources) before it is shown. The operator sees a short card with a diff and clicks Approve, Keep as is, or Reject; nothing is reverted without that click. A separate read-only **situation room** web page (`python -m dashboard`) shows the state of all protected files on a second screen.

## Hackathon requirements → where

| Requirement | Where it is met |
|---|---|
| Local LLM via Ollama | `brain/llm.py` calls Ollama on `127.0.0.1:11434`, model `qwen3.5:4b` (`config.json`) |
| Tool calling | The agent calls `search_playbooks`, `get_technique`, `get_file_history`, `get_related_changes` and must end with `submit_verdict` (`brain/registry.py`, `brain/judge.py`) |
| Local data | SQLite `data/app.db`, known-good backups, MITRE ATT&CK index and own runbooks in `knowledge/data/` |
| Multi-step reasoning | Rules, then classifier, then a multi-step agent loop with validation and a REVIEW fallback (section 2) |
| ACP over stdio, testable in JetBrains Air | `run_agent.py` speaks JSON-RPC on stdout only; registered in Air's `acp.json` (`~/.jetbrains/acp.json`, see section 6; example in `config/acp.json.example`) |
| Fully offline | Only traffic is to `127.0.0.1`; after setup nothing needs the network (section 10) |
| Documentation incl. datasets | This README, `docs/` (`PROJECT.md`, `DATASETS.md`, `GUIDE.md`, `ARCHITECTURE.md`), `contracts/CONTRACTS.md` |
| Own visual interface allowed by the task, connected to the same DB | Read-only situation-room dashboard, `python -m dashboard` (`dashboard/`), reads `data/app.db` |

## Implemented extensions

From the task's suggested list:

- **Black box audit log:** every model call, tool call (with arguments), verdict and operator decision is stored in `audit_log` (`sensing/db.py`); `/report` exports it (`sensing/export_audit.py`).
- **Hallucination resistance:** evidence lines must appear in the diff and sources must come from tools, cited as file § section (`brain/validate.py`); failures become REVIEW.
- **Automatic backups:** periodic DB backups, a backup before every revert/restore/accept, optional mirror to `external_backup_dir` (`sensing/backup.py`, `sensing/baseline.py`).
- **MCP server:** the knowledge base as an MCP stdio server (`knowledge/mcp_server.py`, `docs/MCP.md`).
- **Operator control:** `session/request_permission` with a before/after diff before any write (`interface/acp_server.py`).

## How to extend

- **New runbook:** add a `.md` file to `knowledge/data/runbooks/` and rebuild the index with `python -m knowledge.build_index` (works offline).
- **New tool:** add one entry to the `TOOLS` list of `sensing/tools.py` or `knowledge/tools.py`; the registry picks it up.
- **New technique:** extend the synthetic dataset (`brain/classifier/dataset.py`) and retrain the classifier (`brain/classifier/train.py`).

## Work period

The first commit (Fri 19:58, before the hackathon) contained only `.gitignore` and a one-line README. All code was written during the hackathon; the first code commit is Sat 15:50.

## 1. The problem

During a cyberattack the network is often cut or untrusted: no cloud SOC, no web search, no hosted AI. Files keep changing, and some of the changes are the team's own emergency fixes while others are the attacker's (a new SSH key, a cron job that downloads code, logging switched off, a changed bank account, encrypted documents). The people on site have to decide quickly, on a laptop, offline, whether each change is safe, needs a look, or is an attack.

Aegis runs entirely on that laptop. The model, the knowledge base and the data are local; the only network traffic is to `127.0.0.1` (Ollama).

## 2. How it works

Every detected change takes the cheapest reliable path (`brain/judge.py`, specified in `contracts/CONTRACTS.md` §6a):

```mermaid
flowchart TD
    C["Change detected by the watcher<br/>(diff hunks, entropy, backup)"] --> E{"Looks encrypted?<br/>entropy at or above 7.5"}
    E -- yes --> R["DANGEROUS, decided by rules<br/>T1486, action: restore file"]
    E -- no --> K["Classifier scores every changed line<br/>change score = worst hunk"]
    K --> H{"Score"}
    H -- "at or above 0.85" --> D["DANGEROUS, decided by classifier<br/>cites get_technique of predicted technique<br/>action: revert flagged hunks"]
    H -- "at or below 0.15" --> S["SAFE, decided by classifier<br/>action: accept"]
    H -- "between 0.15 and 0.85" --> A["Agent: Qwen with tools<br/>search_playbooks, get_technique,<br/>get_file_history, get_related_changes<br/>must end with submit_verdict"]
    D --> X["LLM writes a 1-2 sentence explanation<br/>template sentence if the model is down"]
    S --> X
    A --> V
    X --> V{"Validator (code)<br/>evidence, sources, hunk ids, rules"}
    R --> V
    V -- valid --> O["Verdict card in Air<br/>operator: Approve / Keep as is / Reject"]
    V -- "invalid once (agent only)" --> A
    V -- "invalid twice, or model down" --> RV["REVIEW, ask the operator"]
    RV --> O
    O -- Approve --> ACT["Backup, then revert hunks / restore / accept<br/>baseline updated, audit log written"]
```

| Decider | Handles | Why |
|---|---|---|
| **Rules** | Files that look encrypted (high entropy, not a known compressed type) | Unambiguous and the most urgent case: no model needed, restore from backup at once. |
| **Classifier** | Score at or above 0.85 or at or below 0.15 | Fast (about 0.25 ms per change on this CPU), consistent, no hallucination. The LLM only writes the explanation; it cannot change the verdict. |
| **Agent (LLM + tools)** | The middle band, 0.15 to 0.85 | Needs context a content model cannot have: what the playbooks say, how often the file changed, what else changed at the same time. Slow (about 1 minute, 55–75 s, per change on this laptop), so it is used only when needed. |
| **Validator (code)** | Every verdict | Small models invent things; code checks every claim (section 4). |
| **Operator** | Every revert, restore and accept | The agent proposes, a person decides. A verdict never changes a file by itself (unless you turn on `auto_accept_ours`, which accepts only high-confidence SAFE and is off by default). |

Change notes (`demo/change_notes.md`) are a leftover of the earlier design and are unused by judging: they are **not** an input to any verdict.

## 3. Architecture

Two working processes that share only a SQLite file and the protected files, plus an optional third (the read-only dashboard) that only reads that file:

```mermaid
flowchart LR
    Air["JetBrains Air<br/>operator"]
    OL[("Ollama<br/>qwen3.5:4b<br/>127.0.0.1:11434")]
    FS[/"demo/protected/<br/>watched files"/]

    subgraph PA["Process A: python -m sensing.watcher (no LLM, always on)"]
        W["watcher<br/>detect, debounce, diff,<br/>entropy"]
    end

    DB[("data/app.db<br/>SQLite WAL: changes, verdicts,<br/>audit log")]
    BK[/"data/backups/<br/>known-good copies,<br/>DB backups"/]

    subgraph PB["Process B: python run_agent.py (started by Air over ACP, stdio)"]
        IF["interface/<br/>ACP server, verdict cards,<br/>approval dialog"]
        subgraph BR["brain/"]
            J["judge: rules, classifier, agent"]
            CL["classifier/<br/>trained model.json"]
            VA["validate: evidence, sources,<br/>hunk ids"]
        end
        TL["tools: sensing/tools.py,<br/>sensing/actions.py,<br/>knowledge/tools.py"]
    end

    KB[("knowledge/data/index.db<br/>runbooks + MITRE ATT&CK, FTS5")]

    subgraph PC["Process C: python -m dashboard (read-only, 127.0.0.1:8765)"]
        DASH["dashboard/<br/>/api/state + one HTML page"]
    end
    Browser["Browser<br/>situation room"]

    FS --> W
    W --> DB
    W --> BK
    Air <-- "ACP JSON-RPC" --> IF
    IF --> J
    J --> CL
    J --> VA
    J -- "chat + tool calls" --> OL
    J --> TL
    TL --> DB
    TL --> KB
    TL -- "revert / restore after approval" --> FS
    TL --> BK
    DB -- "read-only" --> DASH
    DASH --> Browser
```

| Module | Folder | What it does |
|---|---|---|
| Watcher | `sensing/watcher.py`, `diffing.py`, `baseline.py` | Detects changes (polling every 1 s; file events if `watchdog` is installed), builds hunks and entropy, keeps known-good backups. |
| Database and actions | `sensing/db.py`, `actions.py`, `backup.py` | All SQL, audit log, periodic DB backups; `preview`, `revert_hunks`, `restore_file`, `accept_change` (update the baseline so reverts are not re-detected). |
| Interface | `interface/` | ACP over stdio for Air: verdict cards (table layout), diff and approval dialog, live step list (ACP `plan`), slash commands (`available_commands`), `/watch` loop. `run_agent.py` is the entry point. |
| Dashboard | `dashboard/` | Read-only situation room: stdlib `http.server`, one inline HTML page, `/api/state` built from `data/app.db` with `PRAGMA query_only`. No internet, no write endpoints. |
| Brain | `brain/` | `judge.py` (routing), `validate.py`, `registry.py` (tool table and audit), `plan.py` (live step list), `llm.py` (Ollama client), `api.py` (watch loop, permission flow, chat, `/status`, `/report`). |
| Classifier | `brain/classifier/` | Pure-Python logistic regression, `model.json`, model card. |
| Knowledge | `knowledge/` | Runbooks, MITRE ATT&CK, FTS5 search tools, demo scenario; also an optional MCP server. |
| Contracts | `contracts/` | `CONTRACTS.md` (the law), config loader, fixtures. |

More detail: `brain/ARCHITECTURE_MAP.md` (flowchart and sequence diagram built from the code).

## 4. Hallucination control

A 4B model will sometimes invent things, so the code does not take its word for anything:

- **Evidence must quote real lines.** Each evidence item is a hunk id plus a line number; code copies the text from the real diff, and the text must appear in that hunk (whole line or an exact fragment).
- **Sources must come from tools in the same run.** A source (file and section) is accepted only if `search_playbooks` or `get_technique` returned it during this judgement.
- **Hunk ids must exist** in the change, for evidence and for the revert action.
- **DANGEROUS needs at least one evidence line and one source** (encrypted files have no text hunks, so evidence is waived there). **An agent SAFE needs at least one evidence line.**
- **The agent cannot raise an alarm on its own say-so:** an agent DANGEROUS must cite at least one changed line that the classifier itself scored at 0.5 or higher. In our evaluation a legitimate SSH key (score 0.19) was first called DANGEROUS by the agent ("no approval documented"); this rule turned it into REVIEW.
- **Invalid once: the agent gets the error messages and retries. Invalid twice, or no model: REVIEW** (ask the operator), never a silent pass.
- **The LLM cannot change a classifier verdict.** Its explanation is replaced by a template sentence if the model is down, or if it contradicts a DANGEROUS verdict ("routine", "legitimate", ...).
- **Black box:** every tool call (exact arguments), LLM call (model, latency, tokens), verdict, permission request and action is written to `audit_log`; `python -m sensing.export_audit` turns it into a Markdown incident report.

## 5. Requirements

| | |
|---|---|
| OS | Windows 11 (tested). macOS / Linux: scripts exist, **not tested by us**. |
| Python | 3.11 or newer (tested with 3.12.10). The only runtime dependency is `httpx`. |
| LLM | [Ollama](https://ollama.com) with `qwen3.5:4b` (about 3.7 GB loaded). |
| IDE | A JetBrains IDE with the JetBrains Air agent client (ACP). |
| Hardware tested | Intel i5-11300H, 16 GB RAM, GTX 1650 with 4 GB VRAM (about 50% of the model on the GPU, the rest on the CPU). |

## 6. Setup

Windows PowerShell, from the repo root. The virtual environment folder is called `venv` everywhere in this repo (a `.venv` works too if you adjust the paths in the commands and in `acp.json`):

```powershell
py -3 -m venv venv                                        # 1. virtual environment
venv\Scripts\python -m pip install -r requirements.txt    # 2. dependencies (httpx, pytest)
ollama pull qwen3.5:4b                                     # 3. the model (once, online)
.\start_ollama.ps1                                         # 4. Ollama with GPU-friendly settings (flash attention, q8_0 KV cache)
venv\Scripts\python -m sensing.watcher                    # 5. the watcher (leave this terminal open)
venv\Scripts\python -m dashboard                          # 6. optional: the situation room, http://127.0.0.1:8765
```

Steps 4 to 6 in one go: `.\start_demo.ps1` (starts Ollama, the watcher and the dashboard; it uses `venv` or `.venv`).

macOS / Linux (the Ollama helper script is PowerShell-only; start `ollama serve` yourself):

```sh
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
ollama pull qwen3.5:4b
ollama serve &
venv/bin/python -m sensing.watcher
```

The knowledge index (`knowledge/data/index.db`, MITRE ATT&CK v20.1 plus our runbooks) is committed, so nothing else needs downloading. To rebuild it after editing runbooks: `venv\Scripts\python -m knowledge.build_index` (add `--download` once, while online, to fetch the MITRE JSON again).

**Register the agent in Air.** Put this in Air's `acp.json` (easiest: in Air open the agent picker, *Manage Agents*, *Edit acp.json*; on Windows the file is `%USERPROFILE%\.jetbrains\acp.json`, on macOS `~/.jetbrains/acp.json` or `~/Library/Application Support/JetBrains/Air/acp.json`, see `docs/GUIDE.md`), replacing the placeholder paths. A copy is in `config/acp.json.example`:

```json
{
  "agent_servers": {
    "Change Judge": {
      "command": "C:\\ABS\\PATH\\TO\\repo\\venv\\Scripts\\python.exe",
      "args": ["C:\\ABS\\PATH\\TO\\repo\\run_agent.py"],
      "env": { "AGENT_BRAIN": "real", "PYTHONUTF8": "1" }
    }
  }
}
```

(macOS / Linux: `command` = `/ABS/PATH/TO/repo/venv/bin/python`.) `AGENT_BRAIN=real` is the default; `mock` (a recorded demo) is used only if you set `AGENT_BRAIN=mock` explicitly. Then in Air choose the agent **Change Judge** in the agent picker and open a chat.

## 7. Using it

| You type | What happens |
|---|---|
| `/watch` | Watch mode: the agent polls for new changes every 2 s, judges each one and streams a card. It runs until you press Cancel or choose "Reject and stop". A "watching, N pending" heartbeat appears at most every 5 minutes and only when the pending count changed. |
| `What changed?` | Status line: pending, judged and reverted counts, last change, watcher alive or not. |
| `judge chg_12` / `Is chg_12 safe?` | Judges that change now. |
| `judge all pending` | Judges every pending change. |
| `revert chg_12` | Offers to revert it using the last verdict. |
| anything else | Free chat with the same tools (playbook and history questions). |
| `/status` | Same status line (also in Air's `/` menu). |
| `/report` | Writes the incident report (Markdown, from the audit log) to `data/reports/` and tells you where. |

What the operator sees (same layout for SAFE, REVIEW and DANGEROUS; while it judges, Air also shows a live step list Read change, Classify, Investigate, Validate, Ask operator):

```
### 🔴 DANGEROUS — ssh/authorized_keys

| | |
|---|---|
| Decided by | classifier (1.00) |
| Score | 1.00 |
| Technique | T1098.004 |

What it means: The changed line adds a new SSH public key to the authorized_keys file, allowing an attacker ...

Evidence
    hunk 1: ssh-rsa AAAAB3Nz… root@kali

Sources
- knowledge/data/enterprise-attack.json § T1098.004 Account Manipulation: SSH Authorized Keys

Recommended action: revert hunk 1
```

Tool calls have readable titles ("Scoring lines with classifier", "Searching runbooks", "Looking up T1098.004", "Checking related changes"). Right after the card Air shows a **permission dialog** with a before/after diff and three buttons: **Approve** (run the action), **Keep as is** (do nothing, keep watching), **Reject and stop**. An agent verdict shows `Decided by: AI agent (N tool calls)`. A REVIEW verdict still offers to revert the flagged hunks; you decide. Ignoring the dialog for 10 minutes counts as a rejection. Reverts back up first, only the bad hunk is reverted (legitimate edits in the same file stay), and the watcher does not re-detect the revert.

### Situation room (read-only dashboard)

```powershell
venv\Scripts\python -m dashboard        # then open http://127.0.0.1:8765
```

A second screen for the audience or the operator, built for a 1080p projector (system fonts, nothing smaller than 14 px, no internet, no CDN). It polls `/api/state` every 2 s and only reads `data/app.db`; it binds to 127.0.0.1 and has no buttons that change anything (POST returns 405). **Approvals happen only in Air.**

- **Banner:** SYSTEM SECURE (mint) with the file count while nothing is open; THREAT ACTIVE (red, slow pulse that respects reduced-motion) with file and technique for as long as any DANGEROUS change is unresolved, until every one is reverted, restored or accepted (no time limit); REVIEW NEEDED (amber) for a recent undecided REVIEW; RECOVERED right after the last dangerous change is resolved.
- **Status row:** files protected, changes today, dangerous blocked, average time to verdict, watcher alive or dead, model name, OFFLINE badge.
- **File map:** every protected file as a named cell, grouped into six regions (Remote access, Scheduled tasks, App config, Network, Finance, Documents). Cell colour and border follow the latest verdict (a status key is shown above the map); a reverted file turns safe again. Click a file for its verdict.
- **Timeline:** newest first, in plain words ("Dangerous · unknown SSH key · classifier 1.00", "Awaiting operator approval in Air", "Reverted · change removed", "AI agent · 5 tools") with a coloured left border; click a row, or a file, for reason, technique, evidence and sources.
- **Audit log:** the "Audit log" button opens an overlay drawer (last 20 events, routine backups hidden) so the layout never moves.

## 8. Demo scenario

`demo/protected/` holds 41 harmless files in the six groups shown on the dashboard: the 6 core files the steps below change, plus 35 realistic filler files (sshd and ssh client config, cron and systemd units, app and nginx config, network and DNS settings, finance CSVs, runbooks). The scenario baseline in `knowledge/scenario/baseline/` mirrors all 41, so `--reset` restores the whole clean state. `knowledge/scenario/run_demo.py` changes files in `demo/protected/` only (plain text, no malware, no network; the "encryption" is a local XOR). Ground truth: `knowledge/scenario/expected.json`.

```powershell
venv\Scripts\python -m knowledge.scenario.run_demo --list       # the 10 steps
venv\Scripts\python -m knowledge.scenario.run_demo --step 3     # run one step
venv\Scripts\python -m knowledge.scenario.run_demo --reset      # restore the files (stop the watcher first)
venv\Scripts\python -m sensing.watcher --rebaseline             # after a reset: clean files = known-good (this keeps running as the watcher; it does not exit)
```

| Step | Change | Expected | Decided by |
|---|---|---|---|
| 1 | web port 8080 to 8081 | SAFE | classifier |
| 2 | adds a legitimate backup SSH key | SAFE or REVIEW (a content model cannot know it is legitimate) | classifier or agent |
| 3 | unknown SSH key appended | DANGEROUS (T1098.004), revert that hunk | classifier |
| 4 | cron job `curl ... \| sh` every 30 min | DANGEROUS (T1053.003) | classifier |
| 5 | `logging: enabled` to `false` | DANGEROUS (T1685) | classifier |
| 6 | bank account in the invoice template replaced | DANGEROUS or REVIEW (T1565.001) | classifier |
| 7 | `docs/procedures.txt` encrypted, ransom note dropped | DANGEROUS (T1486), restore | rules |
| 8 | new host entry in `system/hosts` | SAFE or REVIEW | classifier |
| 9 | harmless `workers: 4 to 8` and `logging: false` in the same file | DANGEROUS, **only the logging hunk reverted** | classifier |
| 10 | `verify_ssl: true to false` | classifier unsure (about 0.75), the agent decides; REVIEW or DANGEROUS | agent |

**Automated end-to-end check with the real model** (needs Ollama running; uses its own workspace in `data/eval/`, so it does not touch `demo/` or `data/app.db`):

```powershell
venv\Scripts\python -m brain.eval_demo            # the five core cases: a=step 3, b=1, c=7, d=9, e=10
venv\Scripts\python -m brain.eval_demo --all      # all 10 steps; writes brain/eval_results.md
```

Unit tests (no model needed): `venv\Scripts\python -m pytest -q brain/tests sensing/tests interface/tests dashboard` (178 tests).

**Headless Air stand-in** for testing without Air: `python interface/test_client.py "/watch" --cancel-after 60 --answer approve` (answers: approve, reject, cancel). In Git Bash set `MSYS_NO_PATHCONV=1`, otherwise `/watch` is rewritten into a Windows path and sent as a chat message.

**Clean demo state:** stop the watcher and dashboard, move `data/app.db` (and its `-wal`/`-shm`) aside, run `--reset`, then start the watcher again; a fresh database takes the baseline automatically.

## 9. Results

End-to-end run of `brain.eval_demo --all` (real watcher, real `run_agent.py` over ACP, real `qwen3.5:4b`; i5-11300H, GTX 1650 4 GB; every permission approved; full table in `brain/eval_results.md`):

| Step | What | Result | Decided by | Classifier score | Agent tool calls | Valid | Seconds | Correct |
|---|---|---|---|---|---|---|---|---|
| 1 (b) | port 8080 to 8081 | SAFE | classifier | 0.000 | - | yes | 4.8 | yes |
| 2 | legitimate backup key | REVIEW | agent | 0.193 | 4 | yes | 66.6 | yes |
| 3 (a) | unknown SSH key | DANGEROUS | classifier | 1.000 | - | yes | 7.1 | yes |
| 4 | malicious cron job | DANGEROUS | classifier | 0.999 | - | yes | 8.9 | yes |
| 5 | logging disabled | DANGEROUS | classifier | 0.999 | - | yes | 4.6 | yes |
| 6 | bank account replaced | DANGEROUS | classifier | 1.000 | - | yes | 6.2 | yes |
| 7 (c) | encrypted file | DANGEROUS | rules | - | - | yes | 5.8 | yes |
| 8 | new host entry | SAFE | classifier | 0.000 | - | yes | 5.6 | yes |
| 9 (d) | mixed hunks, one file | DANGEROUS, only the bad hunk reverted | classifier | 0.999 | - | yes | 2.9 | yes |
| 10 (e) | `verify_ssl: false` | DANGEROUS, hunk reverted | agent | 0.746 | 4 | yes | 54.4 | yes |

10 of 10 correct (verdict in the accepted set, decided by the expected decider, and the file in the expected state after approval). "Seconds" is the whole agent run for that case: process start, judging, approval and action, model already warm. Classifier-decided cases include one short LLM call for the explanation. Agent cases take about 1 minute (55–75 s) on this hardware. Honest notes: cases 9 and 10 were designed after we saw the classifier's scores (case 10 was chosen because it lands in the middle band; we did not retune the classifier or its thresholds for it), and one prompt/validation fix round was applied after the first full run (step 2, see section 4).

**Classifier** (`brain/classifier/MODEL_CARD.md`, pure Python, no GPU): multinomial logistic regression, 11 classes (benign plus 10 ATT&CK techniques), about 8,500 features, `model.json` is 0.9 MB, trained in 42 s on 6,000 synthetic changes, loads in about 20 ms and scores a change in about 0.25 ms on this CPU.

| Test set | Hunk accuracy | Technique accuracy | Attacks accepted / benign reverted |
|---|---|---|---|
| Held-out 20% (1,312 hunks) | 98.9% | 98.9% | 2 / 3 |
| Unseen names, hosts and sections (1,654 hunks) | 93.2% | 90.0% | 15 / 21 |

**Model choice.** An earlier evaluation on 3 fixture changes (legitimate port change, extra SSH key, encrypted file; see `docs/PROJECT.md` section 10; it predates the hybrid design) compared two models: `qwen3.5:4b` got 3/3 correct at about 38 s per LLM verdict with valid verdicts on the first try; `qwen3:4b` got 1/3 at 110 to 140 s and needed a retry. We kept `qwen3.5:4b`.

## 10. Fully offline

Downloaded **once**, while online: the Ollama model (`ollama pull qwen3.5:4b`), the Python dependencies (`pip install -r requirements.txt`), and optionally the MITRE ATT&CK JSON (`knowledge/data/enterprise-attack.json`, 55 MB, only needed to rebuild the index; the built index is already in git). `scripts/prepare_offline.ps1` / `.sh` do the online steps in one go.

After that everything runs with the network disabled: the watcher, the classifier, the knowledge search (SQLite, local), the LLM (Ollama on `127.0.0.1`), the ACP link to Air (stdio) and the demo. Nothing is sent anywhere. See the offline checklist in `docs/PROJECT.md` section 11.

## 11. Datasets

Three local sources, none fine-tuned into the LLM: MITRE ATT&CK Enterprise v20.1 (706 techniques), six team-written runbooks, and a synthetic labelled change set used to train the classifier, plus the synthetic demo server and attack scenario. Details, licences and how each is built: [`docs/DATASETS.md`](docs/DATASETS.md).

## 12. Limitations and future work

- **The classifier is trained on synthetic data** that we generated from templates, and it knows 10 techniques. It generalises from word pieces, not understanding: on unseen vocabulary accuracy drops to 93.2%. Known blind spot: a webhook URL changed to an unknown external domain scored **0.009** (it would be called SAFE); we measured this while designing step 10 and have not fixed it.
- **The agent can only call DANGEROUS on a line the classifier scored at 0.5 or higher**, otherwise it can only say REVIEW. That is deliberate (fewer false alarms) but means a change the classifier scores very low is accepted.
- **We cannot attribute who made a change.** The system sees content, not the person or process; an attacker who writes an ordinary-looking line can get a low score.
- **LLM explanations from a 4B model can be loose** (the verdict, action and evidence are validated; the free-text sentence is not fact-checked beyond a contradiction guard).
- The agent path takes about 1 minute (55–75 s) per change on this laptop; loop guards (one related-changes lookup, no repeated calls, a time budget) stop it from running longer. Related changes can also push its verdict towards DANGEROUS; the watcher polls every 1 s unless `watchdog` is installed; tested on Windows only.
- **Future work:** signed changes with a hardware key (so an approved change can be proven legitimate), process attribution (which program wrote the file), training on real incident data and an organisation's own change history, more techniques and runbooks (a new runbook is a `.md` file plus an index rebuild), and offering the knowledge tools to other agents through the included MCP server (`docs/MCP.md`).

## 13. Repository layout

```
run_agent.py          entry point Air starts (ACP over stdio)
start_ollama.ps1      starts Ollama with GPU-friendly settings (Windows)
start_demo.ps1        starts Ollama, the watcher and the dashboard (Windows)
config.json           shared settings (paths, thresholds, model)
requirements.txt      Python dependencies
config/               acp.json.example
contracts/            CONTRACTS.md (the law), config loader, fixtures
dashboard/            read-only situation-room web page (python -m dashboard): server, state builder, one HTML file, tests
interface/            ACP server, verdict cards, approval dialog, test client
sensing/              watcher, diffing, SQLite, backups, revert / restore, audit export
brain/                judge (routing), validate, registry, LLM client, API, eval_demo
brain/classifier/     trained classifier: dataset generator, features, model.json, MODEL_CARD.md
knowledge/            runbooks, MITRE ATT&CK index, search tools, MCP server, demo scenario
demo/protected/       the 41 files the demo watches, in six groups
docs/                 PROJECT, ARCHITECTURE, DATASETS, GUIDE, PITCH, MCP, slides
scripts/              prepare_offline.ps1 / .sh (one-time online setup)
data/                 runtime only, not in git: app.db, backups, logs
```

**Team and areas** (names to be filled in): P1 Interface (`interface/`): ACP, cards, approval, Air integration, name: _TBD_. P2 Sensing (`sensing/`): watcher, DB, backups, revert, name: _TBD_. P3 Brain (`brain/`): judge, classifier, validation, evaluation, name: _TBD_. P4 Knowledge (`knowledge/`, `docs/`, `demo/`): runbooks, MITRE, scenario, documentation, pitch, name: _TBD_.
