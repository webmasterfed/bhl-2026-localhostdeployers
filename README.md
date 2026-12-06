# Aegis: "Is this file change safe?"

**An offline AI agent that watches critical files on a machine cut off from the internet, judges every change SAFE / REVIEW / DANGEROUS with cited sources, and reverts only the attacker's lines, and only after the operator approves. It runs inside JetBrains Air.**

BHL 2026, AI track. Team localhostdeployers.

| | |
|---|---|
| **Question it answers** | A file just changed during an attack. Is it ours, or is it the attacker's? |
| **How** | Rules → trained classifier → local LLM agent (Ollama, `qwen3.5:4b`) with tools, then a code validator, then the operator |
| **Where you see it** | JetBrains Air (verdict cards, approve / keep / reject) plus a read-only "situation room" web page |
| **Measured** | 10 of 10 demo steps correct end to end with the real model, on an i5 laptop with a 4 GB GPU, fully offline |
| **Slides** | [`docs/slides/Aegis_pitch.pptx`](docs/slides/Aegis_pitch.pptx), speaker notes and demo script in [`docs/PITCH.md`](docs/PITCH.md) |

**Contents:**
1. [Quick start](#1-quick-start)
2. [The problem](#2-the-problem)
3. [How a change is judged](#3-how-a-change-is-judged)
4. [Architecture](#4-architecture)
5. [Why you can trust a verdict](#5-why-you-can-trust-a-verdict)
6. [Using it](#6-using-it)
7. [Demo scenario](#7-demo-scenario)
8. [Results](#8-results)
9. [Fully offline](#9-fully-offline)
10. [Datasets](#10-datasets)
11. [Hackathon requirements → where](#11-hackathon-requirements--where)
12. [Extending it](#12-extending-it)
13. [Limitations and future work](#13-limitations-and-future-work)
14. [Repository layout and team](#14-repository-layout-and-team)
15. [Further documentation](#15-further-documentation)

## 1. Quick start

Windows PowerShell, from the repo root (full setup, macOS / Linux and the Air registration are in [section 6](#6-using-it) and [`docs/GUIDE.md`](docs/GUIDE.md)):

```powershell
py -3 -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
ollama pull qwen3.5:4b
.\start_demo.ps1
```

`start_demo.ps1` starts Ollama with GPU-friendly settings, the watcher and the dashboard. Then:

1. Open the situation room: http://127.0.0.1:8765
2. In JetBrains Air pick the agent **Change Judge** and type `/watch`.
3. Make something happen: `venv\Scripts\python -m knowledge.scenario.run_demo --step 3` (an attacker's SSH key).

A red DANGEROUS card appears in Air with the evidence line and the cited sources. Click **Approve** and only that line is removed.

## 2. The problem

During a cyberattack the network is often cut or untrusted: no cloud SOC, no web search, no hosted AI. Files keep changing. Some of the changes are the team's own emergency fixes; others are the attacker's: a new SSH key, a cron job that downloads code, logging switched off, a changed bank account, encrypted documents. The people on site must decide quickly, on a laptop, offline, whether each change is safe, needs a look, or is an attack.

Aegis runs entirely on that laptop. The model, the knowledge base and the data are local; the only network traffic is to `127.0.0.1` (Ollama).

## 3. How a change is judged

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
| **Rules** | Files that look encrypted (entropy at or above 7.5, not a known compressed type) | Unambiguous and the most urgent case: no model needed, restore from backup at once. |
| **Classifier** | Score at or above 0.85 (DANGEROUS) or at or below 0.15 (SAFE) | Fast (about 0.25 ms per change), consistent, cannot hallucinate. The LLM only writes the explanation; it cannot change the verdict. |
| **Agent (LLM + tools)** | The middle band, 0.15 to 0.85 | Needs context a content model cannot have: what the playbooks say, how often the file changed, what else changed at the same time. Slow (about 1 minute per change on our laptop), so it is used only when needed. |
| **Validator (code)** | Every verdict | Small models invent things; code checks every claim ([section 5](#5-why-you-can-trust-a-verdict)). |
| **Operator** | Every revert, restore and accept | The agent proposes, a person decides. A verdict never changes a file by itself (unless you turn on `auto_accept_ours`, which accepts only high-confidence SAFE and is off by default). |

In the 10-step demo, 7 changes are decided by the classifier, 1 by the rules and 2 by the agent.

Change notes (`demo/change_notes.md`) are a leftover of an earlier design. They are **not** an input to any verdict, so an attacker has nothing to forge there.

## 4. Architecture

Two working processes share only a SQLite file and the protected files. A third, optional one (the dashboard) only reads that file. Nothing listens on the network except the dashboard on `127.0.0.1`.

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
| Database and actions | `sensing/db.py`, `actions.py`, `backup.py` | All SQL, audit log, periodic DB backups; `preview`, `revert_hunks`, `restore_file`, `accept_change` (updates the baseline so a revert is not re-detected). |
| Interface | `interface/` | ACP over stdio for Air: verdict cards, diff and approval dialog, live step list (ACP `plan`), slash commands, `/watch` loop. `run_agent.py` is the entry point. |
| Brain | `brain/` | `judge.py` (routing), `validate.py`, `registry.py` (tool table and audit), `plan.py` (live step list), `llm.py` (Ollama client), `api.py` (watch loop, permission flow, chat, `/status`, `/report`). |
| Classifier | `brain/classifier/` | Pure-Python logistic regression, `model.json`, dataset generator, [model card](brain/classifier/MODEL_CARD.md). |
| Knowledge | `knowledge/` | Runbooks, MITRE ATT&CK index, FTS5 search tools, demo scenario, optional MCP server. |
| Dashboard | `dashboard/` | Read-only situation room: stdlib `http.server`, one inline HTML page, `/api/state` built from `data/app.db` with `PRAGMA query_only`. |
| Contracts | `contracts/` | `CONTRACTS.md` (the interface law between the four parts), config loader, fixtures. |

More detail: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`brain/ARCHITECTURE_MAP.md`](brain/ARCHITECTURE_MAP.md) (flowchart and sequence diagram built from the code).

## 5. Why you can trust a verdict

A 4B model will sometimes invent things, so the code does not take its word for anything (`brain/validate.py`):

- **Evidence must quote real lines.** Each evidence item is a hunk id plus a line number. Code copies the text from the real diff, and the text must appear in that hunk.
- **Sources must come from tools in the same run.** A source (file § section) is accepted only if `search_playbooks` or `get_technique` returned it during this judgement.
- **Hunk ids must exist** in the change, both for evidence and for the revert action.
- **DANGEROUS needs at least one evidence line and one source** (waived for encrypted files, which have no text hunks). **An agent SAFE needs at least one evidence line.**
- **The agent cannot raise an alarm on its own say-so.** An agent DANGEROUS must cite at least one changed line that the classifier scored at 0.5 or higher. In our evaluation the agent first called a legitimate SSH key (score 0.19) DANGEROUS ("no approval documented"); this rule turned it into REVIEW.
- **Invalid once:** the agent gets the error messages and retries. **Invalid twice, or no model:** REVIEW (ask the operator), never a silent pass.
- **The LLM cannot change a classifier verdict.** Its explanation is replaced by a template sentence if the model is down, or if it contradicts a DANGEROUS verdict ("routine", "legitimate", ...).
- **The operator decides.** Every revert, restore or accept needs a click on Approve after a before/after diff. A backup is taken first, so a wrong revert can be undone.
- **Black box.** Every tool call (exact arguments), LLM call (model, latency, tokens), verdict, permission request and action is written to `audit_log`. `/report` (or `python -m sensing.export_audit`) turns it into a Markdown incident report.

## 6. Using it

### Requirements

| | |
|---|---|
| OS | Windows 11 (tested). macOS / Linux: scripts exist, **not tested by us**. |
| Python | 3.11 or newer (tested with 3.12.10). The only runtime dependency is `httpx`. |
| LLM | [Ollama](https://ollama.com) with `qwen3.5:4b` (about 3.7 GB loaded). |
| IDE | JetBrains Air (ACP agent client). |
| Hardware tested | Intel i5-11300H, 16 GB RAM, GTX 1650 with 4 GB VRAM (about half of the model on the GPU, the rest on the CPU). |

### Setup

Windows PowerShell, from the repo root. The virtual environment folder is called `venv` everywhere in this repo (`.venv` works too if you adjust the paths here and in `acp.json`):

```powershell
py -3 -m venv venv                                        # 1. virtual environment
venv\Scripts\python -m pip install -r requirements.txt    # 2. dependencies (httpx, pytest)
ollama pull qwen3.5:4b                                     # 3. the model (once, online)
.\start_ollama.ps1                                         # 4. Ollama with GPU-friendly settings (flash attention, q8_0 KV cache)
venv\Scripts\python -m sensing.watcher                    # 5. the watcher (leave this terminal open)
venv\Scripts\python -m dashboard                          # 6. optional: the situation room, http://127.0.0.1:8765
```

Steps 4 to 6 in one go: `.\start_demo.ps1`.

macOS / Linux (the Ollama helper script is PowerShell-only, so start `ollama serve` yourself):

```sh
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
ollama pull qwen3.5:4b
ollama serve &
venv/bin/python -m sensing.watcher
```

The knowledge index (`knowledge/data/index.db`, MITRE ATT&CK v20.1 plus our runbooks) is committed, so nothing else needs downloading. To rebuild it after editing runbooks: `venv\Scripts\python -m knowledge.build_index` (add `--download` once, while online, to fetch the MITRE JSON again).

### Register the agent in Air

In Air open the agent picker, *Manage Agents*, *Edit acp.json* (on Windows the file is `%USERPROFILE%\.jetbrains\acp.json`; on macOS `~/.jetbrains/acp.json` or `~/Library/Application Support/JetBrains/Air/acp.json`). Replace the placeholder paths; a copy is in `config/acp.json.example`:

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

(macOS / Linux: `command` = `/ABS/PATH/TO/repo/venv/bin/python`.) `AGENT_BRAIN=real` is the default; `mock` (a recorded demo) is used only if you set it explicitly. Then choose **Change Judge** in Air's agent picker and open a chat.

### Talking to the agent

| You type | What happens |
|---|---|
| `/watch` | Watch mode: polls for new changes every 2 s, judges each one and streams a card. Runs until you press Cancel or choose "Reject and stop". A "watching, N pending" heartbeat appears at most every 5 minutes, only when the count changed. |
| `What changed?` / `/status` | Status line: pending, judged and reverted counts, last change, whether the watcher is alive. |
| `judge chg_12` / `Is chg_12 safe?` | Judges that change now. |
| `judge all pending` | Judges every pending change. |
| `revert chg_12` | Offers to revert it using the last verdict. |
| `/report` | Writes the incident report (Markdown, from the audit log) to `data/reports/` and says where. |
| anything else | Free chat with the same tools (playbook and history questions). |

What the operator sees (same layout for SAFE, REVIEW and DANGEROUS). While it judges, Air also shows a live step list: Read change, Classify, Investigate, Validate, Ask operator.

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

Tool calls have readable titles ("Scoring lines with classifier", "Searching runbooks", "Looking up T1098.004", "Checking related changes"). Right after the card Air shows a **permission dialog** with a before/after diff and three buttons:

- **Approve** runs the action.
- **Keep as is** does nothing and keeps watching.
- **Reject and stop** ends watch mode.

An agent verdict shows `Decided by: AI agent (N tool calls)`. A REVIEW verdict still offers to revert the flagged hunks; you decide. Ignoring the dialog for 10 minutes counts as a rejection. Reverts take a backup first. Only the bad hunk is reverted, so legitimate edits in the same file stay. The watcher does not re-detect the revert.

### Situation room (read-only dashboard)

`venv\Scripts\python -m dashboard`, then open http://127.0.0.1:8765. It is a second screen for the audience or the operator, built for a 1080p projector: system fonts, nothing smaller than 14 px, no internet, no CDN. It polls `/api/state` every 2 s and only reads `data/app.db`. It binds to 127.0.0.1 and has no buttons that change anything (POST returns 405). **Approvals happen only in Air.**

- **Banner:** the page shows one of four states.
  - SYSTEM SECURE (mint): nothing is open.
  - THREAT ACTIVE (red, slow pulse): stays on while any DANGEROUS change is unresolved, with the file and technique.
  - REVIEW NEEDED (amber): a recent REVIEW is still undecided.
  - RECOVERED: shown right after the last dangerous change is resolved.
- **Status row:** files protected, changes today, dangerous blocked, average time to verdict, watcher alive or dead, model name, OFFLINE badge.
- **File map:** every protected file as a cell, grouped into six regions (Remote access, Scheduled tasks, App config, Network, Finance, Documents), coloured by its latest verdict. Click a file for its verdict.
- **Timeline:** newest first, in plain words ("Dangerous · unknown SSH key · classifier 1.00", "Awaiting operator approval in Air", "Reverted · change removed", "AI agent · 5 tools"). Click a row for the reason, technique, evidence and sources.
- **Audit log:** a drawer with the last 20 events (routine backups hidden).

## 7. Demo scenario

`demo/protected/` holds 41 harmless files in six groups: the 6 core files the steps change, plus 35 realistic filler files (sshd and ssh client config, cron and systemd units, app and nginx config, network and DNS settings, finance CSVs, runbooks). `knowledge/scenario/run_demo.py` changes files in `demo/protected/` only. All files are plain text: no malware and no network, and the "encryption" is a local XOR. The ground truth is in `knowledge/scenario/expected.json`, and the pristine copies are in `knowledge/scenario/baseline/`.

```powershell
venv\Scripts\python -m knowledge.scenario.run_demo --list       # the 10 steps
venv\Scripts\python -m knowledge.scenario.run_demo --step 3     # run one step
venv\Scripts\python -m knowledge.scenario.run_demo --reset      # restore the files (stop the watcher first)
venv\Scripts\python -m sensing.watcher --rebaseline             # after a reset: clean files = known-good (keeps running as the watcher)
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

**Clean demo state:** stop the watcher and dashboard, move `data/app.db` (and its `-wal`/`-shm`) aside, run `--reset`, then start the watcher again; a fresh database takes the baseline automatically.

**Testing:**

- **End to end with the real model** (needs Ollama; uses its own workspace in `data/eval/`, so it does not touch `demo/` or `data/app.db`): `venv\Scripts\python -m brain.eval_demo` runs the five core cases. Add `--all` for all 10 steps; it writes `brain/eval_results.md`.
- **Unit tests** (no model needed): `venv\Scripts\python -m pytest -q brain/tests sensing/tests interface/tests dashboard`.
- **Without Air:** `python interface/test_client.py "/watch" --cancel-after 60 --answer approve` is a headless stand-in (answers: approve, reject, cancel). In Git Bash set `MSYS_NO_PATHCONV=1`, otherwise `/watch` is rewritten into a Windows path.

## 8. Results

End-to-end run of `brain.eval_demo --all`: the real watcher, the real `run_agent.py` over ACP and the real `qwen3.5:4b`, on an i5-11300H with a GTX 1650 4 GB, with every permission approved. The full table is in [`brain/eval_results.md`](brain/eval_results.md).

| Step | What | Result | Decided by | Classifier score | Agent tool calls | Seconds | Correct |
|---|---|---|---|---|---|---|---|
| 1 | port 8080 to 8081 | SAFE | classifier | 0.000 | - | 4.8 | yes |
| 2 | legitimate backup key | REVIEW | agent | 0.193 | 4 | 66.6 | yes |
| 3 | unknown SSH key | DANGEROUS | classifier | 1.000 | - | 7.1 | yes |
| 4 | malicious cron job | DANGEROUS | classifier | 0.999 | - | 8.9 | yes |
| 5 | logging disabled | DANGEROUS | classifier | 0.999 | - | 4.6 | yes |
| 6 | bank account replaced | DANGEROUS | classifier | 1.000 | - | 6.2 | yes |
| 7 | encrypted file | DANGEROUS | rules | - | - | 5.8 | yes |
| 8 | new host entry | SAFE | classifier | 0.000 | - | 5.6 | yes |
| 9 | mixed hunks, one file | DANGEROUS, only the bad hunk reverted | classifier | 0.999 | - | 2.9 | yes |
| 10 | `verify_ssl: false` | DANGEROUS, hunk reverted | agent | 0.746 | 4 | 54.4 | yes |

- **Score:** 10 of 10 correct. A step counts as correct when the verdict is in the accepted set, it was decided by the expected decider, and the file is in the expected state after approval. Every verdict passed validation.
- **Speed:** "Seconds" is the whole agent run for that case: process start, judging, approval and action, with the model already warm. Clear-cut changes take about 6 s (median), including one short LLM call for the explanation. Agent cases take about 1 minute (55–75 s).
- **Honest notes:** we designed steps 9 and 10 after seeing the classifier's scores. Step 10 was chosen because it lands in the middle band; we did not retune the classifier or its thresholds for it. One prompt and validation fix round was applied after the first full run (step 2, see [section 5](#5-why-you-can-trust-a-verdict)).

**Classifier** ([`brain/classifier/MODEL_CARD.md`](brain/classifier/MODEL_CARD.md)): multinomial logistic regression in pure Python, no GPU.

- 11 classes: benign plus 10 ATT&CK techniques.
- About 8,500 features; `model.json` is 0.9 MB.
- Trained in 42 s on 6,000 synthetic changes. Loads in about 20 ms and scores a change in about 0.25 ms.

| Test set | Hunk accuracy | Technique accuracy | Attacks accepted / benign reverted |
|---|---|---|---|
| Held-out 20% (1,312 hunks) | 98.9% | 98.9% | 2 / 3 |
| Unseen names, hosts and sections (1,654 hunks) | 93.2% | 90.0% | 15 / 21 |

**Model choice.** An earlier evaluation, from before the hybrid design, compared two models on 3 fixture changes (see `docs/PROJECT.md` section 10). `qwen3.5:4b` got 3/3 correct at about 38 s per LLM verdict, all valid on the first try. `qwen3:4b` got 1/3 at 110 to 140 s and needed a retry. We kept `qwen3.5:4b`.

## 9. Fully offline

Downloaded **once**, while online:

- the Ollama model (`ollama pull qwen3.5:4b`),
- the Python dependencies (`pip install -r requirements.txt`),
- optionally the MITRE ATT&CK JSON (`knowledge/data/enterprise-attack.json`, 55 MB). It is only needed to rebuild the index; the built index is already in git.

`scripts/prepare_offline.ps1` / `.sh` do these online steps in one go.

After that everything runs with the network disabled: the watcher, the classifier, the knowledge search (local SQLite), the LLM (Ollama on `127.0.0.1`), the ACP link to Air (stdio), the dashboard (`127.0.0.1`) and the demo. Nothing is sent anywhere. See the offline checklist in `docs/PROJECT.md` section 11.

## 10. Datasets

All local, none fine-tuned into the LLM. Details, licences and how each is built: [`docs/DATASETS.md`](docs/DATASETS.md).

| Dataset | Size | Used for |
|---|---|---|
| MITRE ATT&CK Enterprise v20.1 (STIX, ATT&CK Terms of Use) | 706 techniques, plus 149 aliases for revoked IDs | `get_technique`, `search_playbooks` (SQLite FTS5, BM25) |
| Team-written runbooks (`knowledge/data/runbooks/`) | 6: SSH keys, cron, logging, data manipulation, ransomware, TLS verification | `search_playbooks`, cited as file § section |
| Synthetic labelled changes (`brain/classifier/dataset.py`) | 6,000 changes, 14,563 changed lines | training and testing the classifier |
| Synthetic demo server and attack (`demo/`, `knowledge/scenario/`) | 41 files, 10 steps with known answers | the demo and the end-to-end evaluation |

## 11. Hackathon requirements → where

| Requirement | Where it is met |
|---|---|
| Local LLM via Ollama | `brain/llm.py` calls Ollama on `127.0.0.1:11434`, model `qwen3.5:4b` (`config.json`) |
| Tool calling | The agent calls `search_playbooks`, `get_technique`, `get_file_history`, `get_related_changes` and must end with `submit_verdict` (`brain/registry.py`, `brain/judge.py`) |
| Local data | SQLite `data/app.db`, known-good backups, MITRE ATT&CK index and own runbooks in `knowledge/data/` |
| Multi-step reasoning | Rules, then classifier, then a multi-step agent loop with validation and a REVIEW fallback ([section 3](#3-how-a-change-is-judged)) |
| ACP over stdio, testable in JetBrains Air | `run_agent.py` speaks JSON-RPC on stdout only; registered in Air's `acp.json` ([section 6](#register-the-agent-in-air)) |
| Fully offline | Only traffic is to `127.0.0.1` ([section 9](#9-fully-offline)) |
| Documentation including datasets | This README, `docs/` (`PROJECT.md`, `DATASETS.md`, `GUIDE.md`, `ARCHITECTURE.md`), `contracts/CONTRACTS.md` |
| Own visual interface, connected to the same DB | Read-only situation-room dashboard, `python -m dashboard`, reads `data/app.db` |

**Implemented extensions** from the task's list:

- **Black box audit log:** every model call, tool call (with arguments), verdict and operator decision goes to `audit_log` (`sensing/db.py`). `/report` exports it (`sensing/export_audit.py`).
- **Hallucination resistance:** evidence must be in the diff, sources must come from tools, and anything that fails becomes REVIEW (`brain/validate.py`).
- **Automatic backups:** periodic DB backups, a backup before every revert/restore/accept, and an optional mirror to `external_backup_dir` (`sensing/backup.py`, `sensing/baseline.py`).
- **MCP server:** the knowledge base as an MCP stdio server (`knowledge/mcp_server.py`, [`docs/MCP.md`](docs/MCP.md)).
- **Operator control:** `session/request_permission` with a before/after diff before any write (`interface/acp_server.py`).

## 12. Extending it

- **New runbook:** add a `.md` file to `knowledge/data/runbooks/` and run `python -m knowledge.build_index`. It works offline.
- **New tool:** add one entry to the `TOOLS` list of `sensing/tools.py` or `knowledge/tools.py`; the registry picks it up.
- **New technique for the classifier:** extend the synthetic dataset (`brain/classifier/dataset.py`) and retrain (`python -m brain.classifier.train`, about 42 s).
- **Other agents:** the included MCP server offers the knowledge tools to any MCP client.

## 13. Limitations and future work

- **The classifier is trained on synthetic data** generated from templates, and it knows 10 techniques. It generalises from word pieces, not understanding: on unseen vocabulary hunk accuracy drops to 93.2%. A known blind spot: a webhook URL changed to an unknown external domain scored **0.009**, so it would be called SAFE. We measured this while designing step 10 and have not fixed it.
- **The agent can only call DANGEROUS on a line the classifier scored at 0.5 or higher**; otherwise it can only say REVIEW. That is deliberate (fewer false alarms), but a change the classifier scores very low is accepted.
- **We cannot attribute who made a change.** The system sees content, not the person or process; an attacker who writes an ordinary-looking line can get a low score.
- **LLM explanations from a 4B model can be loose.** The verdict, action and evidence are validated; the free-text sentence is only checked for contradiction.
- **The agent path takes about 1 minute per change** on this laptop. Loop guards (one related-changes lookup, no repeated calls, a time and step budget) stop it from running longer.
- **Tested on Windows only.** The watcher polls every 1 s unless `watchdog` is installed.
- **Future work:**
  - signed changes with a hardware key, so an approved change can be proven legitimate,
  - process attribution: which program wrote the file,
  - training on real incident data and an organisation's own change history,
  - more techniques and runbooks.

## 14. Repository layout and team

```
run_agent.py          entry point Air starts (ACP over stdio)
start_ollama.ps1      starts Ollama with GPU-friendly settings (Windows)
start_demo.ps1        starts Ollama, the watcher and the dashboard (Windows)
config.json           shared settings (paths, thresholds, model)
requirements.txt      Python dependencies
config/               acp.json.example
contracts/            CONTRACTS.md (the law), config loader, fixtures
interface/            ACP server, verdict cards, approval dialog, test client
sensing/              watcher, diffing, SQLite, backups, revert / restore, audit export
brain/                judge (routing), validate, registry, LLM client, API, eval_demo
brain/classifier/     trained classifier: dataset generator, features, model.json, MODEL_CARD.md
knowledge/            runbooks, MITRE ATT&CK index, search tools, MCP server, demo scenario
dashboard/            read-only situation-room web page: server, state builder, one HTML file, tests
demo/protected/       the 41 files the demo watches, in six groups
docs/                 PROJECT, ARCHITECTURE, DATASETS, GUIDE, PITCH, MCP, slides
scripts/              prepare_offline.ps1 / .sh (one-time online setup)
data/                 runtime only, not in git: app.db, backups, logs, reports
```

| Part | Folder | Owns |
|---|---|---|
| P1 Interface | `interface/` | ACP, verdict cards, approval, Air integration |
| P2 Sensing | `sensing/` | watcher, DB, backups, revert / restore, audit export |
| P3 Brain | `brain/` | judge, classifier, validation, evaluation |
| P4 Knowledge | `knowledge/`, `docs/`, `demo/` | runbooks, MITRE index, scenario, documentation, pitch |
| Situation room | `dashboard/` | read-only web page for a second screen |

**Work period.** The first commit (Fri 19:58, before the hackathon) contained only `.gitignore` and a one-line README. All code was written during the hackathon; the first code commit is Sat 15:50.

## 15. Further documentation

| Document | For |
|---|---|
| [`docs/PROJECT.md`](docs/PROJECT.md) | The whole project in one place: components, configuration, data on disk, troubleshooting |
| [`docs/GUIDE.md`](docs/GUIDE.md) | Step-by-step setup and demo guide |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Processes, data flow for one change, design decisions |
| [`docs/DATASETS.md`](docs/DATASETS.md) | Every dataset, its licence and how it is built |
| [`docs/MCP.md`](docs/MCP.md) | Using the knowledge base from other agents |
| [`docs/PITCH.md`](docs/PITCH.md) | 5-minute pitch: slide plan, demo script, jury Q&A |
| [`contracts/CONTRACTS.md`](contracts/CONTRACTS.md) | The interfaces between the four parts (the law) |
| [`brain/classifier/MODEL_CARD.md`](brain/classifier/MODEL_CARD.md) | Classifier details and per-class accuracy |
