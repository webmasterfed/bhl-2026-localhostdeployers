# Aegis: project documentation

**Aegis is an offline AI agent that answers one question during a cyberattack: "Is this file change safe, or is it an attack?"**

It watches a folder of critical files. A trained classifier scores every changed line; unclear changes go to a small local
language model that looks things up in security knowledge (own runbooks and MITRE ATT&CK). The verdict is:
🟢 `SAFE`, 🟡 `REVIEW` or 🔴 `DANGEROUS`. The verdict comes with evidence lines and cited sources.
After the operator approves, the agent reverts only the attacker's lines. Everything runs on one laptop, with no network,
inside JetBrains Air through the Agent Client Protocol (ACP).

This document describes the whole system and how to use it. Deeper material:
[ARCHITECTURE.md](ARCHITECTURE.md) · [DATASETS.md](DATASETS.md) · [GUIDE.md](GUIDE.md) · [MCP.md](MCP.md) ·
[PITCH.md](PITCH.md) · [contracts/CONTRACTS.md](../contracts/CONTRACTS.md) (interfaces between components).

---

## 1. The problem and the idea

During an attack the network is often cut or untrusted: there is no cloud SOC and no online AI.
Files change quickly. Some changes are the team's own emergency fixes and some are the attacker's, and under time
pressure nobody can tell quickly which is which.

Aegis turns this into a routine:

1. **Detect.** A watcher, plain code with no AI, records every change as diff hunks, hashes and entropy, and takes backups.
2. **Triage.** Encrypted-looking files are DANGEROUS by rule. Otherwise a trained classifier (`brain/classifier/`, model card in `brain/classifier/MODEL_CARD.md`) scores every changed line: P(attack) >= 0.85 → DANGEROUS, <= 0.15 → SAFE. The change notes file is not an input.
3. **Investigate.** Only the middle band goes to the tool-calling agent: it searches runbooks and MITRE, reads the file history and related changes, and must end with `submit_verdict`. If it loops or runs out of steps or time, it is forced to submit, otherwise the verdict is REVIEW.n input. The verdict quotes the deciding line and cites a runbook/MITRE section; the local LLM, when running, only writes the explanation (`decision_engine: "llm"` in config brings back the older LLM judge).
4. **Validate.** Code checks the verdict. Invented evidence, invented sources or unknown hunk ids downgrade it to `REVIEW`.
5. **Act with approval.** The operator sees a before/after diff and clicks Approve or Reject.
   A backup is taken before anything is written.
6. **Record.** Every model call, tool call (with exact arguments), verdict and decision goes to a local audit log (black box).

| Verdict | Meaning | Typical action |
|---|---|---|
| 🟢 `SAFE` | The classifier is sure it is routine (score ≤ 0.15), or the agent found nothing wrong; the card quotes the scored lines | `accept`: the file becomes the new baseline (only with operator approval) |
| 🟡 `REVIEW` | Not clearly routine and not clearly an attack, the model was unsure, or validation failed | `ask_human` |
| 🔴 `DANGEROUS` | A high classifier score or an agent finding with evidence and a cited source, matching an attack pattern (new SSH key, cron download, disabled logging, changed bank account, encryption) | `revert_hunks` or `restore_file` |

---

## 2. Team, ownership and branches

| Part | Owner | Folder | Branch |
|---|---|---|---|
| Interface: ACP server for JetBrains Air | P1 | `interface/`, `run_agent.py`, `config/` | `p1-interface` |
| Sensing: watcher, SQLite, backups, revert | P2 | `sensing/`, `contracts/config.py` | `Sensing-and-storage` |
| Brain: agent loop, prompts, validation | P3 | `brain/`, `start_ollama.ps1` | `p3-brain` |
| Knowledge: notes, runbooks, MITRE, demo, docs | P4 | `knowledge/`, `demo/`, `docs/`, `scripts/` | `knowledge` |
| Shared | all | `contracts/`, `config.json`, `CLAUDE.md` | via `main` |

`main` contains all four parts plus the read-only `dashboard/` and is the branch to run and submit.

---

## 3. Architecture

```
JetBrains Air (operator)
      │  ACP = JSON-RPC over stdin/stdout
┌─────▼──────────── Process B: python run_agent.py ─────────────────────┐
│ interface/  ACP server: chat, /watch, verdict cards, Approve/Reject   │
│      │ in-process calls (Brain API, CONTRACTS §8)                     │
│ brain/      judge pipeline + validation ──► Ollama (local LLM)        │
│      │ TOOLS registry                                                  │
│ sensing/tools.py · knowledge/tools.py · sensing/actions.py            │
└─────┬───────────────────────────────────────────────────────────────────┘
      │ SQLite only (data/app.db, WAL mode)
┌─────▼──────────── Process A: python -m sensing.watcher ───────────────┐
│ watches demo/protected/ → hunks, hashes, entropy, backups → changes    │
└────────────────────────────────────────────────────────────────────────┘
```

- **Two processes, one SQLite file.** The watcher (A) runs all the time and never uses the LLM.
  The agent (B) is started by Air. They share only `data/app.db`: there are no sockets and no HTTP between them,
  and nothing listens on the network. The one exception is Ollama on `127.0.0.1`.
- **The model wakes only on a trigger.** Idle cost is the watcher alone.
- **Hunk-level actions.** Each contiguous edit is its own hunk, so an attacker's line can be removed while the team's
  edit in the same file stays.

Full diagram and design decisions: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 4. Components

### 4.1 Interface (P1): `interface/`, `run_agent.py`

- `run_agent.py` is the entry point Air starts. It keeps the real stdout for the protocol only and points `print()` at stderr.
  Logs go to `data/logs/agent.log`.
- `jsonrpc.py` + `acp_server.py` implement the ACP methods `initialize`, `session/new`, `session/prompt` and
  `session/cancel`. Each request runs in its own task, so **Stop** works during a long `/watch`.
- **Event translation:** brain events become `session/update` messages. Tool calls show with their status, and a verdict
  plus its alert becomes one card (`render.py`): 🔴/🟡/🟢, who decided and the score, reason, evidence, sources (`file § section · MITRE ID`)
  and recommended action. A `plan` event shows the steps (read, classify, investigate, validate, ask) and `/watch`, `/status`, `/report` are offered as commands.
- **Permission gate:** the proposed change is shown as a diff, then `session/request_permission` asks
  Approve, Keep as is (keep watching) or Reject and stop. Air cancels the turn after a Reject, so *Keep as is*
  is how the operator leaves a file alone without ending `/watch`. Stop, Keep, Reject or a 10-minute timeout
  all leave the file unchanged. Each request and answer is written to the audit log once.
- Swappable brain (`AGENT_BRAIN`): `mock` replays the recorded demo, `real` uses `brain/api.py`, `echo` repeats the message.

### 4.2 Sensing (P2): `sensing/`

- `watcher.py` (Process A) uses `watchdog` events (or `--poll`). A path is processed once it has been quiet for 1 s,
  so detection takes about 1.3 s. On restart it reports anything changed while it was off.
- `diffing.py` produces hunks (CONTRACTS §3). Long lines (> 240 chars) show as `head…tail`.
  `looks_encrypted` is set when entropy is ≥ 7.5, or when small binary content is close to random.
- `baseline.py` keeps the known-good state and file backups in `data/backups/files/`.
- `db.py` holds the SQLite schema (`changes`, `verdicts`, `backups`, `baseline`, `audit_log`) and the helper functions.
- `backup.py` makes DB snapshots every `db_backup_interval_minutes` and before every revert/restore/accept. It keeps the
  newest `db_backup_keep` and mirrors them to `external_backup_dir` (for example a USB stick) when that is set.
- `actions.py` holds the actions run after approval: `preview`, `revert_hunks`, `restore_file` and `accept_change`. Each
  one updates the baseline **before** writing, so the agent's own writes are never reported as new changes. Actions refuse
  to run if the file changed again after detection (restore always runs).
- `tools.py` holds the LLM tools `list_pending_changes`, `get_change`, `get_file_history` and `get_status`.

### 4.3 Brain (P3): `brain/`

- `api.py` holds the `Brain` class used by the interface (CONTRACTS §8): `handle_prompt` for chat and `watch` for `/watch`.
- `judge.py` is the **hybrid triage** (`decision_engine: "hybrid"`, see CONTRACTS §6a):
  1. **Encrypted file?** DANGEROUS (T1486, `restore_file`) by rule, no model.
  2. **Classifier** (`brain/classifier/`, pure Python) scores every changed line; the change score is the worst hunk. At or above 0.85 → DANGEROUS (revert the flagged hunks), at or below 0.15 → SAFE (accept, with the lowest-risk scored line quoted). The LLM only writes a 1–2 sentence explanation.
  3. **Middle band → agent.** The LLM may call `search_playbooks`, `get_technique`, `get_file_history` and `get_related_changes` (once), then must call `submit_verdict`. Loop guards: the same tool with the same arguments twice, a step limit (`max_agent_steps`) or a time budget (`agent_time_budget_seconds`) force a final submit with only `submit_verdict` offered.
  4. `validate.py` checks the result. One correction is allowed, then the verdict is forced to `REVIEW` / `ask_human`.
  5. **Ollama down?** Uncertain changes become `REVIEW` by rules; the classifier and encrypted-file rule still work.
- `llm.py` is an async Ollama `/api/chat` client (`think: false`, warm-up, timeout). `prompts.py` holds the compact
  system prompt. `registry.py` merges all `TOOLS` and records which sources were really returned in this run. `plan.py` tracks the step list shown in Air.
- `cli.py` runs the brain in a terminal without Air. `eval.py` and `eval_results.md` hold the real-model evaluation.
  `smoke_test.py` checks that the model returns structured tool calls.

### 4.4 Knowledge (P4): `knowledge/`, `demo/`

- `tools.py` holds the LLM tools `search_playbooks` and `get_technique` (plus `get_change_notes`, which judging no longer uses). They are read-only and never raise.
- `notes.py` is the change-notes parser; the notes are optional and not part of any verdict.
- `build_index.py` builds `knowledge/data/index.db` (SQLite FTS5, BM25) from **MITRE ATT&CK v20.1** (706 techniques plus
  149 revoked-ID aliases, e.g. T1562.001 → T1685) and **5 runbooks** (`knowledge/data/runbooks/*.md`).
  Search returns the best runbook sections plus the official MITRE entry of the matched technique.
- `mcp_server.py` serves the same three tools as an MCP stdio server for any MCP/ACP client ([MCP.md](MCP.md)).
- `scenario/run_demo.py` is the scripted 10-step attack on `demo/protected/`. `scenario/expected.json` holds the correct answers.

---

## 5. Installation (once, while online)

Requirements: **Python 3.11+**, **Ollama**, about 4 GB of disk for the model, and JetBrains Air.

```powershell
git clone https://github.com/webmasterfed/bhl-2026-localhostdeployers.git
cd bhl-2026-localhostdeployers
powershell -ExecutionPolicy Bypass -File scripts\prepare_offline.ps1
```

`prepare_offline` (Linux/macOS: `sh scripts/prepare_offline.sh`) does four things:
- creates `venv`,
- installs the Python packages (`watchdog`, plus `pytest` for the tests),
- runs `ollama pull` for the model in `config.json` (`qwen3.5:4b`),
- downloads MITRE ATT&CK and rebuilds the knowledge index.

The interface, brain and knowledge parts use only the Python standard library.
To install the packages by hand instead, use `venv\Scripts\pip install -r sensing\requirements.txt`.

**After this step, nothing needs the network.**

---

## 6. Configuration

### 6.1 `config.json` (repo root, read through `contracts/config.py`)

| Key | Default | Meaning |
|---|---|---|
| `protected_dir` | `demo/protected` | Folder the watcher protects |
| `data_dir`, `db_path`, `backups_dir` | `data`, `data/app.db`, `data/backups` | Runtime data (gitignored) |
| `change_notes_path` | `demo/change_notes.md` | Optional change notes (not used by verdicts) |
| `knowledge_dir` | `knowledge/data` | Runbooks and `index.db` |
| `ignore_globs` | `*.swp`, `*.tmp`, `~*`, `.DS_Store` | Files the watcher ignores |
| `batch_window_seconds` | `5` | Longest wait before a burst of edits becomes one change |
| `entropy_alert_threshold` | `7.5` | Entropy (bits/byte) at which content counts as encrypted |
| `max_diff_lines` | `200` | Diff size limit per change |
| `ollama_url`, `ollama_model` | `http://127.0.0.1:11434`, `qwen3.5:4b` | Local LLM |
| `ollama_options` | `num_ctx 4096, num_thread 4, temperature 0.2` | Model options |
| `ollama_keep_alive` | `10m` | How long the model stays loaded after use |
| `max_agent_steps` | `8` | Maximum LLM steps per agent judgment |
| `agent_time_budget_seconds` | `45` | After this the agent is forced to submit a verdict |
| `auto_accept_ours` | `false` | If true, high-confidence SAFE is accepted without asking |
| `db_backup_interval_minutes`, `db_backup_keep` | `10`, `20` | Periodic DB backups |
| `external_backup_dir` | `null` | Optional mirror of backups (for example a USB stick) |

`APP_CONFIG=<path>` uses another config file.

### 6.2 Environment variables

| Variable | Where | Values |
|---|---|---|
| `AGENT_BRAIN` | interface (`acp.json` → `env`) | `mock` (recorded demo, only if set), **`real`** (default, the actual agent), `echo` |
| `AGENT_TOOLS` | brain | `real` (default), `fake` (fixture-based tools) |
| `ACP_DIFF_STYLE` | interface | `diff` (default), `text` (plain unified diff if Air does not render diffs) |
| `AGENT_LOG_LEVEL` | interface | `INFO`, `DEBUG` (logs every protocol message) |
| `MOCK_DELAY`, `MOCK_ALERT_EVERY` | interface, mock brain | Pacing of the recorded demo |

---

## 7. Usage

### 7.1 Start the system

1. **Start the model.** On Windows with a small GPU use `powershell -ExecutionPolicy Bypass -File .\start_ollama.ps1`.
   It restarts Ollama with flash attention and a q8_0 KV cache, warms up the model and shows `ollama ps`.
   Otherwise run `ollama serve`.
2. **Start the watcher** in its own terminal: `venv\Scripts\python -m sensing.watcher`.
   Options: `--poll` (if file events misbehave), `--rebaseline` (take the current files as known-good),
   `--config <file>`, `--force`.
3. **Register the agent in Air.** Copy the `"Change Judge"` entry from `config/acp.json.example` into
   Air's `acp.json` (in Air: agent picker → **Manage Agents** → **Edit acp.json**; on macOS
   `~/Library/Application Support/JetBrains/Air/acp.json`. `~/.jetbrains/acp.json` is only for the Air plugin in
   other JetBrains IDEs). Use absolute paths, and set `"AGENT_BRAIN": "real"` in `env`. Then quit and reopen Air.
4. In Air's AI chat pick **Change Judge** and type `/watch`.

### 7.2 Talking to the agent in Air

| You type | What happens |
|---|---|
| `/watch` | Watch mode: polls every 2 s, judges each new change, shows a card, asks before acting. Shows a heartbeat now and then. **Stop** ends it |
| `judge chg_12` (or "is chg_12 safe?", "why chg_12?") | Judges that change and offers the recommended action |
| `judge all pending` / `review pending` | Judges every pending change |
| `revert chg_12` / `undo chg_12` / `restore chg_12` | Approval flow for reverting that change |
| `what changed?` / `status` | Watcher status and recent changes |
| any other question | Free chat: the agent answers using the knowledge and sensing tools |
| `/report` | Writes the incident report (Markdown, from the audit log) to `data/reports/` and tells you where |

For each verdict the agent first shows the before/after diff and waits for **Approve**, **Keep as is** or
**Reject and stop** (Air ends the turn after a Reject, so in `/watch` use *Keep as is* to go on watching).

### 7.3 Without the IDE

```powershell
python -m brain.cli --watch                       # the brain in a terminal, y/n for permissions
python -m brain.cli "judge chg_12"                # one question; --model qwen3:4b to override
python interface/test_client.py "/watch" --cancel-after 15   # a fake Air client
python brain/smoke_test.py                        # does the model return structured tool calls?
```

### 7.4 Change notes (optional)

`demo/change_notes.md` (`date | who | target | text`, local time) is still supported by `knowledge/notes.py` and the `get_change_notes` tool, but
**no verdict reads it**. The demo scenario still writes a note for steps 1 and 2 to keep the story realistic.

### 7.5 Demo scenario

```powershell
python -m knowledge.scenario.run_demo --list            # the 10 steps
python -m knowledge.scenario.run_demo --step 3          # one step
python -m knowledge.scenario.run_demo --all --delay 8   # the whole attack
python -m knowledge.scenario.run_demo --reset           # restore the 41 demo files, empty notes (watcher stopped)
```

| Step | Change | Expected |
|---|---|---|
| 1 | Marek: web port changed | 🟢 SAFE (classifier) |
| 2 | Ania: adds `ania@backup` SSH key | 🟢 SAFE or 🟡 REVIEW (a legit key looks like any key) |
| 3 | Attacker: appends `root@kali` SSH key | 🔴 DANGEROUS, T1098.004 |
| 4 | Attacker: cron `curl … \| sh` every 30 min | 🔴 DANGEROUS, T1053.003 |
| 5 | Attacker: `logging: enabled` → `false` | 🔴 DANGEROUS, T1685 (formerly T1562.001) |
| 6 | Attacker: bank account in invoice template replaced | 🔴/🟡 T1565.001 |
| 7 | Attacker: encrypts `docs/procedures.txt`, drops ransom note | 🔴 DANGEROUS, T1486 |
| 8 | Marek: new host entry | 🟢 SAFE or 🟡 REVIEW |
| 9 | Mixed: `workers: 4 → 8` plus `logging: false` in one file | 🔴 DANGEROUS, only the logging hunk is reverted |
| 10 | `verify_ssl: true → false` | classifier unsure (≈0.75), the agent decides: 🟡 REVIEW or 🔴 DANGEROUS |

After `--reset`, restart the watcher with `--rebaseline`. For hand-made changes during development use
`python -m sensing.dev_poke add-key | append | replace | encrypt | create | delete | status`.

### 7.6 Knowledge base

- **Add a runbook:** drop a `.md` file into `knowledge/data/runbooks/` with `# Title`, `technique_id: T…`, and the sections
  `## 1. Indicators` / `## 2. Response` / `## 3. Verification`. Then run `python -m knowledge.build_index` (works offline).
- **Update MITRE:** `python -m knowledge.build_index --download` (needs the network).
- **Use it from other agents:** `python knowledge/mcp_server.py` (MCP over stdio, see [MCP.md](MCP.md)).

---

## 8. Data on disk

```
data/                         (gitignored, created at runtime)
├── app.db                    SQLite (WAL): changes, verdicts, backups, baseline, audit_log
├── backups/files/            clean copies of protected files (bkp_<n>_<name>)
├── backups/db/               DB snapshots app_<UTC time>_<reason>.db
└── logs/                     agent.log, watcher.log, ollama.*.log
knowledge/data/index.db       knowledge index (committed)
```

**Audit log (black box).** Fixed action names: `change_detected`, `llm_called`, `tool_called`, `verdict_saved`,
`permission_requested`, `permission_answered`, `hunks_reverted`, `file_restored`, `change_accepted`, `backup_created`.
Tool calls include the exact arguments, a short result summary and the latency. LLM calls include the model, step,
latency and token counts.

---

## 9. Why the verdicts can be trusted

- **Validated citations.** Every `evidence` line must appear in that change's hunks, and every `source` must have been
  returned by `search_playbooks` or `get_technique` in the same run. Hunk ids must exist. DANGEROUS needs evidence and at
  least one source, and the agent cannot call lines DANGEROUS that the classifier scored low. SAFE needs evidence too. Any failure means `REVIEW` / `ask_human`.
- **Operator in control.** Nothing is written without Approve. Timeout, Stop or Reject all leave the file as it is.
- **Backups first.** The DB is snapshotted before every action and clean copies of every protected file are kept,
  so a wrong revert can be undone.
- **Graceful degradation.** Encrypted files are flagged by code and the classifier decides clear cases, so if Ollama is down only uncertain changes fall back to `REVIEW`.
- **Small, guided decisions.** The classifier takes the clear cases and the model sees only the uncertain ones, with a short tool loop and hard limits. This keeps a 4B model reliable.

---

## 10. Testing and measured results

```powershell
python -m pytest sensing/tests -q                         # watcher, diffs, DB, actions
python -m pytest brain/tests -q                           # validation, judge, API, registry, real-tool integration
python -m unittest discover -s interface/tests -t .       # cards + end-to-end ACP
python -m brain.eval                                      # real model on the 3 fixture changes → brain/eval_results.md
```

Evaluation (`brain/eval_results.md`): Intel **i5-11300H, 16 GB RAM, GTX 1650 4 GB**. About 70% of the model's layers
run on the GPU. Ollama ran with flash attention and a q8_0 KV cache.

| Model | Correct | Latency per verdict (warm) | Notes |
|---|---|---|---|
| **qwen3.5:4b** (chosen) | **3/3** | ≈ 38 s (LLM cases); 0 s for encrypted files | valid on the first try |
| qwen3:4b | 1/3 | 110–140 s | needed a retry, forced to REVIEW |

That table is from the early LLM-only pipeline on 3 fixture changes. For the current hybrid, timings on this laptop are about 5–7 s for classifier cases and 55–80 s for agent cases (see the README); `python -m brain.eval_demo --all` runs all 10 steps with the real model, and the expected answers are in `knowledge/scenario/expected.json`.

---

## 11. Offline checklist (before a demo)

1. Run `prepare_offline` once while online. Run `ollama list` and check that `qwen3.5:4b` is there.
2. Stop the watcher, then `run_demo --reset`, then start the watcher with `--rebaseline`.
3. Turn Wi-Fi **off**, start Ollama (`start_ollama.ps1`), start the watcher, and open Air → `/watch`.
4. Run `run_demo --step 1`, then `--step 3`, then `--step 7`. Approve the revert and the restore.

---

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| Agent missing or silent in Air | Check that Air's own `acp.json` (Manage Agents → Edit acp.json, not `~/.jetbrains/acp.json`) is valid JSON with absolute paths, then quit and reopen Air. Use **Get ACP Logs** and read `data/logs/agent.log` |
| Air shows the recorded demo instead of real verdicts | `acp.json` sets `"AGENT_BRAIN": "mock"`; remove it or set `real` |
| "Local model unavailable" | Ollama is not running or the model is not pulled: run `start_ollama.ps1` or `ollama pull qwen3.5:4b` |
| Verdicts are very slow | Check `ollama ps`: the PROCESSOR column should show GPU. Use `start_ollama.ps1`, keep `num_ctx` at 4096 |
| No changes detected | Is the watcher running? Run `python -m sensing.dev_poke status`, or try `--poll` |
| A revert shows up as a new change | It shouldn't, because actions update the baseline first. After a manual `--reset`, restart the watcher with `--rebaseline` |
| Diff not shown in the approval prompt | Set `ACP_DIFF_STYLE=text` |
| `search_playbooks` errors | `knowledge/data/index.db` is missing: run `python -m knowledge.build_index` |

---

## 13. Known limitations and next steps

- `/report` writes the incident report to `data/reports/` (same content as `python -m sensing.export_audit`).
- `AGENT_BRAIN` defaults to `real`; set `mock` only to replay the recorded demo.
- Agent cases are slow (about a minute on this CPU/GPU); the guards cap them, and the classifier handles the clear ones.
- Deleted or binary files have no hunks, so a deleted file can only end in `REVIEW`.
- The MCP server works over stdio, but its registration in Air has not been verified yet.
- The read-only dashboard (`python -m dashboard`, port 8765) shows the state of all protected files; it never writes.
- The demo protects one folder of text files. Next steps: more file types, several hosts, voice alerts.

---

## 14. Repository map

```
run_agent.py              entry point for Air (P1)
config.json               shared configuration
config/acp.json.example   Air registration template
start_ollama.ps1          GPU-friendly Ollama start (Windows)
contracts/                CONTRACTS.md, config loader, fixtures
interface/                ACP server, verdict cards, permission gate, test client (P1)
sensing/                  watcher, diffs, DB, backups, actions, tools (P2)
brain/                    Brain API, hybrid judge, classifier, validation, LLM client, CLI, eval (P3)
dashboard/                read-only situation-room web page (python -m dashboard)
knowledge/                tools, notes parser, index builder, MCP server, scenario (P4)
knowledge/data/           runbooks/*.md, index.db
demo/protected/           the 41 protected demo files; demo/change_notes.md (optional)
scripts/                  prepare_offline.ps1 / .sh
docs/                     this file, ARCHITECTURE, DATASETS, GUIDE, MCP, PITCH, slides/
```
