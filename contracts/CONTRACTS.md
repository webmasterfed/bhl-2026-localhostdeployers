# CONTRACTS — shared interfaces (read this first)

> Every person's Claude Code / Codex session must load **this file + their own plan**.
> This file is the law. Changing anything here = message the whole team first, then update this file in `main`.
> Project name is still open — code uses neutral package names below.

---

## 0. Global decisions

| Item | Decision |
|---|---|
| Language | Python 3.11+ |
| OS | Cross-platform — use `pathlib`, no hard-coded `/` paths |
| Process A | **Watcher** — `python -m sensing.watcher` (started manually in a terminal; always on, no LLM) |
| Process B | **Agent** — `python run_agent.py` (started by JetBrains Air via `acp.json`; contains interface + brain + tools) |
| A → B communication | **Only via SQLite** (`data/app.db`). No sockets, no HTTP between our parts. |
| Process C | **Dashboard** (optional) — `python -m dashboard`, a read-only web page on `http://127.0.0.1:8765` (stdlib only, no internet). It only reads `data/app.db` (`PRAGMA query_only`) and serves `/api/state`; it has no write endpoints. All approvals stay in Air. |
| Inside Process B | Plain Python imports (interface → brain → tools) |
| LLM | Ollama at `http://127.0.0.1:11434`, model from config |
| Time format | ISO 8601 UTC with `Z`, e.g. `"2026-12-05T15:02:11Z"` |
| IDs | `chg_<int>`, `bkp_<int>`, `vrd_<int>`, `note_<int>` (strings) |
| Logging | **Never print to stdout in Process B** (stdout = ACP channel). Use `logging` → stderr or `data/logs/*.log` |

## 1. Repository layout (one folder = one owner)

```
repo/
├── run_agent.py            # [P1] entry point for acp.json
├── config.json             # [shared] see §2
├── contracts/              # [shared] this file, types.py, fixtures/
│   ├── CONTRACTS.md
│   ├── types.py            # TypedDicts mirroring §3–§8
│   └── fixtures/           # sample JSON for mocks (§9)
├── interface/              # [P1] ACP server
├── sensing/                # [P2] watcher, DB, backups, revert, sensing tools
├── brain/                  # [P3] agent loop, prompts, verdict validation, plan.py (live step list)
├── dashboard/              # [new] read-only situation room (Process C)
├── knowledge/              # [P4] playbooks, MITRE, notes, demo scenario
│   └── scenario/
├── demo/protected/         # [P4 creates content, P2 watches it]
├── data/                   # runtime: app.db, backups/, logs/  (gitignored)
└── docs/                   # [P4]
```

Branches: `p1-interface`, `p2-sensing`, `p3-brain`, `p4-knowledge`. Never edit another person's folder; ask them.

## 2. `config.json` (shared, read by everyone)

```json
{
  "protected_dir": "demo/protected",
  "data_dir": "data",
  "db_path": "data/app.db",
  "backups_dir": "data/backups",
  "change_notes_path": "demo/change_notes.md",
  "knowledge_dir": "knowledge/data",
  "ignore_globs": ["*.swp", "*.tmp", "~*", ".DS_Store"],
  "batch_window_seconds": 5,
  "entropy_alert_threshold": 7.5,
  "max_diff_lines": 200,
  "decision_engine": "hybrid",
  "ollama_url": "http://127.0.0.1:11434",
  "ollama_model": "qwen3.5:4b",
  "ollama_options": { "num_ctx": 8192, "num_thread": 4, "temperature": 0.2 },
  "ollama_keep_alive": "10m",
  "max_agent_steps": 8,
  "auto_accept_ours": false,
  "db_backup_interval_minutes": 10,
  "db_backup_keep": 20,
  "external_backup_dir": null
}
```
`decision_engine` is `"hybrid"` (§6a). Optional: `llm_explains` (default true), `explain_timeout_seconds` (default 20). Agent loop guards: `max_agent_steps` (8) and `agent_time_budget_seconds` (default 45); on a repeated identical tool call, a second `get_related_changes`, or an exhausted budget the agent is forced to submit (only `submit_verdict` offered), otherwise REVIEW.
All paths are relative to repo root. Load via `contracts/config.py` → `load_config() -> dict` (P2 writes it in the first hour; trivial).

## 3. Change event (Watcher → DB → Brain)

Written by P2 into table `changes`. Returned by tools `list_pending_changes` / `get_change`.

```json
{
  "change_id": "chg_12",
  "path": "ssh/authorized_keys",
  "kind": "modified",
  "detected_at": "2026-12-05T15:14:03Z",
  "old_sha256": "ab12…",
  "new_sha256": "cd34…",
  "entropy_before": 4.31,
  "entropy_after": 4.35,
  "is_binary": false,
  "looks_encrypted": false,
  "backup_id": "bkp_7",
  "hunks": [
    {
      "hunk_id": 1,
      "header": "@@ -3,0 +4,2 @@",
      "lines": [
        { "op": "+", "new_line_no": 4, "old_line_no": null, "text": "ssh-ed25519 AAAAC3Nz… ania@backup" },
        { "op": "+", "new_line_no": 5, "old_line_no": null, "text": "ssh-rsa AAAAB3Nz… root@kali" }
      ]
    }
  ],
  "diff_truncated": false,
  "status": "pending"
}
```

Rules:
- `kind` ∈ `"created" | "modified" | "deleted"`.
- `path` is relative to `protected_dir`, forward slashes.
- `looks_encrypted = entropy_after >= entropy_alert_threshold and not a known compressed type`.
- If `is_binary` or `looks_encrypted`: `hunks = []`.
- `op` ∈ `"+" | "-" | " "` (context lines included, max 2 per side).
- `status` ∈ `"pending" | "processing" | "judged" | "reverted" | "accepted"`.

## 4. Change note (P4 file format → tool output)

File `demo/change_notes.md` — one note per line, written by humans:

```
2026-12-05 15:02 | Marek | app/config.yaml | changed web port to 8080 because of firewall issue
2026-12-05 15:10 | Ania  | ssh/authorized_keys | added backup user key
```
Format: `YYYY-MM-DD HH:MM | author | path-or-glob | free text` (local time; parser converts to UTC). Lines starting with `#` ignored.

Parsed form:
```json
{ "note_id": "note_2", "ts": "2026-12-05T14:10:00Z", "author": "Ania",
  "target": "ssh/authorized_keys", "text": "added backup user key", "line_no": 2 }
```

## 5. Playbook search result (P4 → Brain)

```json
{
  "results": [
    {
      "source_file": "knowledge/data/runbooks/persistence-ssh-keys.md",
      "section": "## 2. Response",
      "technique_id": "T1098.004",
      "title": "Account Manipulation: SSH Authorized Keys",
      "snippet": "Remove unknown keys, rotate credentials, check other hosts…",
      "score": 0.82
    }
  ]
}
```
`technique_id` may be `null` for runbook sections without one. `snippet` ≤ 400 chars.

## 6. Verdict (Brain → DB + Interface)

Produced by code (rules / classifier) or by the agent through the `submit_verdict` tool, **validated by code** before saving.
Change notes (§4) are **not** an input to any verdict.

```json
{
  "verdict_id": "vrd_5",
  "change_id": "chg_12",
  "verdict": "DANGEROUS",
  "confidence": "high",
  "reason": "The added key 'root@kali' matches SSH authorized-keys persistence (T1098.004): an unknown key gives permanent remote access. Revert hunk 2.",
  "evidence": [
    { "hunk_id": 2, "text": "ssh-rsa AAAAB3Nz… root@kali" }
  ],
  "sources": [
    { "source_file": "knowledge/data/runbooks/persistence-ssh-keys.md", "section": "## 2. Response", "technique_id": "T1098.004" }
  ],
  "recommended_action": { "type": "revert_hunks", "hunk_ids": [2] },
  "decided_by": "classifier",
  "classifier_score": 0.9997,
  "created_at": "2026-12-05T15:14:20Z"
}
```
- `verdict` ∈ `"SAFE" | "REVIEW" | "DANGEROUS"` (levels `green | yellow | red`); `confidence` ∈ `"low" | "medium" | "high"`.
- `decided_by` ∈ `"rules" | "classifier" | "agent"`; `classifier_score` = overall P(attack) (worst hunk) or `null` (rules route, classifier unavailable).
- `tool_calls` (int, **agent verdicts only**, optional): how many tools the agent called before `submit_verdict`; shown on the card.
- `recommended_action.type` ∈ `"accept" | "revert_hunks" | "restore_file" | "ask_human"`.
- Validation (P3, code, `brain/validate.py`):
  - every `evidence.text` must appear verbatim in that hunk of that change (the agent gives `hunk_id` + line number; code copies the text);
  - every `sources` entry must have been returned by `search_playbooks`/`get_technique` in this run;
  - `recommended_action.hunk_ids` ⊆ the change's hunks;
  - `DANGEROUS` needs ≥ 1 evidence line (waived for files with no text hunks, e.g. encrypted) and ≥ 1 source;
  - `SAFE` decided by the agent needs ≥ 1 evidence line a classifier `SAFE` or `DANGEROUS` verdict quotes the changed line(s) the classifier scored (the lowest-risk changed line per hunk for SAFE, the flagged lines for DANGEROUS) together with `classifier_score`, so no verdict is shown without evidence;
  - an **agent** `DANGEROUS` must cite at least one changed line the classifier itself scored ≥ 0.5 (a plain addition with no sign of attack is `REVIEW`, never an alarm); skipped when no classifier scores exist;
  - invalid once → the agent gets the errors for one retry; invalid twice → verdict forced to `REVIEW`, action `ask_human` (evidence = lines the classifier flagged, so a revert can still be offered).
- **Granularity note:** revert works per **hunk**, not per line. P4's demo must put the malicious line in its own hunk (separate it from legitimate edits by ≥ 3 unchanged lines).

### 6a. How a verdict is decided (`decision_engine: "hybrid"`, `brain/judge.py`)

1. `looks_encrypted` → `DANGEROUS`, `decided_by: rules`, T1486 cited, action `restore_file`.
2. The trained classifier (`brain/classifier`) scores every changed line; overall = worst hunk.
   - overall ≥ 0.85 → `DANGEROUS`, `decided_by: classifier`, `revert_hunks` on hunks scoring ≥ 0.5, source = `get_technique(<predicted technique>)`;
   - overall ≤ 0.15 → `SAFE`, `decided_by: classifier`, `accept`;
   - for both, the LLM writes a 1–2 sentence `reason` from the diff + technique entry (no tools, short timeout; model down → template sentence).
3. Otherwise the **agent** (LLM + tools, ≤ `max_agent_steps`): first message = compact diff + per-line classifier scores with predicted technique and runner-up. Tools: `search_playbooks`, `get_technique`, `get_file_history`, `get_related_changes`, and it must end with `submit_verdict`. Model unavailable → `REVIEW`, `decided_by: rules`.
4. Validation as above. `REVIEW` still offers `revert_hunks` on the flagged hunks; the operator can reject ("Keep as is"), and watching continues.

## 7. Tools (Python functions the Brain calls)

Each owner exposes in `<pkg>/tools.py`:
```python
TOOLS: list[dict]   # each: {"name": str, "description": str, "parameters": <JSON Schema object>, "fn": callable}
```
`fn(**kwargs) -> dict` — always returns JSON-serialisable dict; on failure returns `{"error": "<message>"}`, never raises.

| Tool | Owner | Params | Returns | Side effects |
|---|---|---|---|---|
| `list_pending_changes` | P2 | `limit:int=10` | `{"changes":[ChangeEvent…]}` (status pending→processing) | marks processing |
| `get_change` | P2 | `change_id:str` | `ChangeEvent` | – |
| `get_file_history` | P2 | `path:str, limit:int=5` | `{"items":[{"change_id","detected_at","kind","status"}]}` | – |
| `get_status` | P2 | – | `{"watched_files":int,"pending":int,"judged":int,"reverted":int,"last_change_at":str\|null,"watcher_alive":bool}` | – |
| `get_change_notes` | P4 | `since_minutes:int=120, path:str\|null=null` | `{"notes":[ChangeNote…]}` | – (exists, but **not used by judging**) |
| `search_playbooks` | P4 | `query:str, k:int=3` | §5 | – |
| `get_technique` | P4 | `technique_id:str` | `{"technique_id","name","description","mitigations":[str],"source_file","section"}` | – |
| `get_related_changes` | P3 (brain registry, read-only, built on the change list + verdicts) | `change_id:str, window_minutes:int=10` | `{"change_id","path","window_minutes","related":[{"change_id","path","kind","detected_at","verdict":str\|null}],"file_changed_before":int}` = other changes within ± window, and how many earlier changes this file had | – |
| `classify_change` | P3 (brain registry) | `change_id:str` | `brain.classifier.predict_change` output: `p_malicious`, `technique`, `label`, `thresholds`, `hunks:[{hunk_id,p_malicious,technique,p_technique,label,evidence,signals,lines:[{line,text,p_malicious,technique,p_technique}],runner_up:{class,label,probability}}]` | – (used by the judge, not offered to the agent) |
| `submit_verdict` | P3 | §6 minus `verdict_id/created_at/decided_by/classifier_score/tool_calls` (added by code) | `{"ok":true,"verdict_id"}` or `{"ok":false,"errors":[…]}` | saves verdict |

**Action functions (NOT exposed to the LLM as tools; called by Brain only after approval):**

| Function | Owner | Signature | Returns |
|---|---|---|---|
| `sensing.actions.revert_hunks` | P2 | `(change_id:str, hunk_ids:list[int]) -> dict` | `{"ok":bool,"path","new_sha256","reverted_hunks":[int],"error":str\|null}` |
| `sensing.actions.restore_file` | P2 | `(change_id:str) -> dict` | `{"ok":bool,"path","restored_from":"bkp_7","new_sha256","error"}` |
| `sensing.actions.accept_change` | P2 | `(change_id:str) -> dict` | `{"ok":bool,"new_backup_id":"bkp_9"}` (current file becomes new baseline) |
| `sensing.actions.preview` | P2 | `(change_id:str, action:dict) -> dict` | `{"path","old_text","new_text"}` = file now vs file after action (for the approval UI) |

Reverts/restores done by the agent must **not** be re-detected as new suspicious changes: `sensing.actions` updates the baseline after writing, and the watcher ignores events whose resulting hash equals the baseline.

## 8. Brain ↔ Interface (in-process Python API)

P3 implements in `brain/api.py`; P1 calls it; P1 mocks it until M1.

```python
class Brain:
    def __init__(self, config: dict): ...

    async def handle_prompt(self, session_id: str, text: str,
                            emit: Emit, ask_permission: AskPermission) -> str:
        """Answer an operator message. Returns stop reason: "end_turn" | "cancelled" | "max_turn_requests"."""

    async def watch(self, session_id: str, emit: Emit, ask_permission: AskPermission,
                    cancelled: asyncio.Event) -> str:
        """Watch mode: loop until cancelled. Poll pending changes every 2 s, judge them, emit alerts,
        ask permission for actions. Returns "cancelled"."""
```

`Emit = Callable[[dict], Awaitable[None]]`. Event dicts:

```json
{"type": "text", "text": "chunk of answer markdown"}
{"type": "tool_start", "id": "t1", "tool": "get_change", "title": "Reading change chg_12", "kind": "read"}
{"type": "tool_end", "id": "t1", "status": "completed", "summary": "1 hunk, 2 lines added"}
{"type": "verdict", "verdict": { …§6… }}
{"type": "alert", "level": "red", "title": "DANGEROUS: ssh/authorized_keys", "verdict_id": "vrd_5"}
{"type": "plan", "entries": [{"content": "Classify", "status": "in_progress"}, …]}
```
- `kind` ∈ ACP tool kinds: `"read" | "edit" | "delete" | "search" | "execute" | "think" | "other"`.
- `status` ∈ `"completed" | "failed"`.
- `level` ∈ `"green" | "yellow" | "red"` (SAFE / REVIEW / DANGEROUS).
- `plan` (optional, live step list while judging one change): `entries` = the steps Read change, Classify, Investigate, Validate, Ask operator with `status` ∈ `"pending" | "in_progress" | "completed"`. The interface forwards it as an ACP `plan` session update; a client that ignores it is unaffected.

`AskPermission = Callable[[dict], Awaitable[str]]` — request dict:
```json
{
  "request_id": "perm_3",
  "title": "Revert 1 hunk in ssh/authorized_keys",
  "action": { "type": "revert_hunks", "change_id": "chg_12", "hunk_ids": [1] },
  "path": "ssh/authorized_keys",
  "old_text": "<file content now>",
  "new_text": "<file content after action>",
  "explanation": "Removes key 'root@kali' (DANGEROUS, T1098.004)."
}
```
Returns `"approved"` or `"rejected"` (cancel/timeout = `"rejected"`).

**Slash commands.** After `session/new` the interface sends an ACP `available_commands_update` advertising `/watch`, `/status` and `/report` (so they appear in Air's `/` menu). `/status` = the pending / judged / reverted counts and watcher state (`get_status`); `/report` = writes the incident report (`sensing.export_audit.build_report`) to `data/reports/audit_<timestamp>.md` and says where. Both are handled by `handle_prompt`.

**Watch mode trigger:** if the operator's message is exactly `/watch` (or starts with it), P1 calls `brain.watch(...)` instead of `handle_prompt`. ACP is request-driven, so alerts are streamed inside this long-running prompt turn; the operator stops it with Cancel.

## 9. Database (P2 owns schema; others use P2's helper functions, not raw SQL)

```sql
CREATE TABLE backups   (backup_id TEXT PRIMARY KEY, path TEXT, sha256 TEXT, stored_path TEXT, created_at TEXT);
CREATE TABLE baseline  (path TEXT PRIMARY KEY, sha256 TEXT, backup_id TEXT, entropy REAL, updated_at TEXT);
CREATE TABLE changes   (change_id TEXT PRIMARY KEY, path TEXT, kind TEXT, detected_at TEXT, status TEXT,
                        event_json TEXT);           -- full §3 object
CREATE TABLE verdicts  (verdict_id TEXT PRIMARY KEY, change_id TEXT, verdict TEXT, created_at TEXT,
                        verdict_json TEXT);         -- full §6 object
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, details_json TEXT);
```
Helpers in `sensing/db.py` (P2): `save_verdict(v:dict)->str`, `get_verdicts(change_id)->list`, `set_change_status(change_id, status)`, `audit(actor:str, action:str, details:dict)`.
`actor` ∈ `"watcher" | "agent" | "operator"`. Use SQLite WAL mode (two processes).

Audit actions (fixed strings): `change_detected`, `llm_called`, `tool_called`, `verdict_saved`, `permission_requested`, `permission_answered`, `hunks_reverted`, `file_restored`, `change_accepted`, `backup_created`.

Required `details` keys (black-box mode):
- `llm_called`: `{"model","step","latency_ms","prompt_tokens","completion_tokens"}`
- `tool_called`: `{"tool","args","ok","result_summary","latency_ms"}` (`args` = exact arguments)
- `verdict_saved`: `{"verdict_id","change_id","verdict","valid":bool,"validation_errors":[…]}`
- `permission_requested` / `permission_answered`: `{"request_id","action","answer"?}`
- `backup_created`: `{"kind":"db"|"file","path","reason":"periodic"|"before_revert"|"accept"}`

## 10. Fixtures for mocks (`contracts/fixtures/`, created by each producer in hour 1)

| File | Producer | Used by |
|---|---|---|
| `change_ssh_theirs.json`, `change_config_ours.json`, `change_encrypted.json` | P2 | P3 |
| `notes.json` | P4 | P3 |
| `search_ssh.json`, `technique_T1098.004.json` | P4 | P3 |
| `verdict_theirs.json`, `brain_events.jsonl` | P3 | P1 |
| `permission_request.json` | P3 | P1 |

## 11. Hackathon requirements → where they are covered (check before M3)

**Hard rules (fail = disqualification risk)**

| Requirement (task PDF) | Covered by | Owner |
|---|---|---|
| All work created between Sat 12:00 and Sun 12:00 | No pre-written code; libraries/models/datasets only. Commit history shows it. | all |
| Local language model (Ollama / LM Studio / llama.cpp) | Ollama + `qwen3.5:4b` | P3 |
| Beyond plain chat: tool calling + local data + multi-step reasoning | §7 tools, judge pipeline, SQLite, FTS knowledge base | P2 P3 P4 |
| Fully autonomous **offline** on a laptop | Everything local; MITRE downloaded once beforehand; deps installed in `venv`. **Demo with Wi-Fi off.** | all |
| ACP over **stdio** + `~/.jetbrains/acp.json`, fully testable in JetBrains Air | `run_agent.py`, `config/acp.json.example` | P1 |
| Online repo, link emailed to katarzyna.kowalska@best.pw.edu.pl by **Sat 14:00**, subject `[BHL][AI][Team name]` | ⚠️ deadline already passed at plan time — send **now** if not done | team lead |
| Project documentation **including the dataset used** | `../README.md`, `docs/DATASETS.md`, `docs/ARCHITECTURE.md` | P4 |
| Presentation emailed by **Sun 11:45** (same address) | slides | P4 |
| If any external/non-local component is used (e.g. bigger model on a stronger machine) → say in presentation it runs offline with proper hardware | slide "Hardware & offline" | P4 |
| Final pitch: 5 min + 3 min Q&A | rehearsed demo script | P4 + all |

**Judging criteria → our evidence**

| Criterion (weight) | What we show | Owner |
|---|---|---|
| Innovation (30%) — tools/MCP, multi-step reasoning, anti-hallucination | hybrid triage: trained classifier + tool-calling agent; validated citations (§6, §6a); MCP server (stretch) | P3 P4 |
| Resilience theme (20%) — no network, info chaos, time pressure, full offline | cyberattack + cut-off scenario; Wi-Fi-off demo; alerts under `/watch` | P4 P1 |
| Practical use (20%) — effective, reliable, fast on weak hardware | 4B model on i5/16 GB; latency per verdict measured & shown; accuracy on scenario (`brain/eval_results.md`) | P3 |
| Design / ease (20%) — clear answers, readable citations, convenient in IDE | short verdict card (P1 Step 5), file + section citations, one-click approval with before/after diff | P1 |
| Completeness (10%) — correct ACP, clean architecture, extensible | contracts, one folder per layer, `TOOLS` registry (new tool = one dict), new runbook = drop a `.md` + rebuild index | all |

**Suggested extensions from the PDF → status**

| Extension | Status | Owner |
|---|---|---|
| Black box: full local audit log (decisions, tool calls, **parameters**) | **Core.** `audit_log.details_json` must include tool `args` + short result summary + model name + latency | P2 schema, P3 logging |
| Hallucination resistance: cite specific files and sections | **Core** (§5, §6 validation) | P3 P4 |
| Automatic backups of DB, reports, agent state (periodic + before critical changes, versioned, optional external drive) | **Core** (cheap): see P2 Step 6b | P2 |
| Operator control: `session/request_permission` + before/after diff | **Core** (§8, P1 Step 6) | P1 |
| Extra tools via MCP server in `acp.json` | Stretch after M2 | P4 |
| Local voice/image (Whisper.cpp / VLM) | Not planned | – |
| Own visual interface (dashboard on same DB) | Stretch, only if time | P1 |

## 12. Milestones

| Time (Sat/Sun) | Milestone |
|---|---|
| **16:30** | M0 — this file agreed, folders + fixtures pushed |
| **19:30** | **M1 — thin end-to-end**: edit file → `/watch` in Air shows verdict → approve → file reverted |
| 23:30 | M2 — real verdicts on full demo scenario, citations validated |
| Sun 09:00 | M3 — feature freeze; only bugs, docs, slides |
| Sun 11:45 | Slides emailed |
