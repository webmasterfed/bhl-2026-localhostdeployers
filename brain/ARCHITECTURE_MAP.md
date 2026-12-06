# Aegis — architecture map (as built, branch `hybrid-triage`)

Built from the code, not from `contracts/CONTRACTS.md`. Where the two differ, the difference is flagged with ⚠️.
Legend: **P1** interface · **P2** sensing · **P3** brain · **P4** knowledge/docs/demo · **shared** contracts, config.

Two OS processes. They never talk to each other directly; they only share `data/app.db` (SQLite, WAL) and the
protected files on disk.

---

## A. Component flowchart

```mermaid
flowchart LR
    Air["JetBrains Air<br/>operator UI"]
    Ollama[("Ollama<br/>qwen3.5:4b<br/>127.0.0.1:11434")]
    FS[/"demo/protected/<br/>files on disk"/]
    Notes[/"demo/change_notes.md"/]

    subgraph PA["Process A: python -m sensing.watcher (no LLM, always on)"]
        W["watcher.py<br/>Watcher"]
        DIFF["diffing.py<br/>entropy + hunks"]
        BASE["baseline.py<br/>known-good backups"]
        BKP["backup.py<br/>DB backups"]
    end

    subgraph PB["Process B: python run_agent.py (started by Air via acp.json)"]
        RA["run_agent.py<br/>protects stdout"]
        subgraph IF["interface/ (P1)"]
            RPC["jsonrpc.py<br/>Connection"]
            ACP["acp_server.py<br/>AcpAgent"]
            RND["render.py<br/>verdict cards"]
            IAUD["audit.py"]
        end
        subgraph BR["brain/ (P3)"]
            API["api.py<br/>Brain"]
            JDG["judge.py<br/>judge_change: rules, classifier, agent"]
            CLS["classifier/<br/>trained model.json<br/>per-line P(attack)"]
            REG["registry.py<br/>Registry + RunContext"]
            VAL["validate.py"]
            LLM["llm.py<br/>OllamaClient"]
            BE["backend.py<br/>load_backend"]
        end
        subgraph SB["sensing/ imported in B (P2)"]
            STOOLS["tools.py<br/>4 sensing tools"]
            ACT["actions.py<br/>preview / revert / restore / accept"]
            DB["db.py<br/>all SQL lives here"]
        end
        subgraph KB["knowledge/ imported in B (P4)"]
            KTOOLS["tools.py<br/>3 knowledge tools"]
            NOTESPY["notes.py<br/>parser"]
        end
    end

    APPDB[("data/app.db<br/>SQLite WAL")]
    BKFILES[/"data/backups/<br/>files + db"/]
    IDX[("knowledge/data/index.db<br/>SQLite FTS5")]
    BUILD["knowledge/build_index.py<br/>offline build"]
    MCP["knowledge/mcp_server.py<br/>optional MCP server"]

    FS -- "mtime/size poll or watchdog" --> W
    W -- "build_event" --> DIFF
    W -- "read/write known-good" --> BASE
    W -- "periodic" --> BKP
    W -- "SQLite: save_change, audit, heartbeat" --> DB
    BASE --> BKFILES
    BKP --> BKFILES

    Air <-- "ACP JSON-RPC over stdio" --> RA
    RA --> RPC
    RPC <--> ACP
    ACP -- "function call: watch / handle_prompt" --> API
    API -- "emit events, ask_permission callbacks" --> ACP
    ACP --> RND
    ACP --> IAUD
    IAUD -- "function call" --> DB

    API --> JDG
    API --> REG
    JDG --> REG
    JDG --> CLS
    REG -- "classify_change" --> CLS
    JDG --> VAL
    REG --> VAL
    API --> LLM
    JDG --> LLM
    LLM -- "HTTP POST /api/chat" --> Ollama
    REG --> BE
    BE -- "function table" --> STOOLS
    BE -- "function table" --> KTOOLS
    BE -- "function calls" --> ACT
    BE -- "audit, save_verdict, set_change_status" --> DB

    STOOLS --> DB
    ACT --> DB
    ACT -- "write file + new baseline" --> FS
    ACT --> BASE
    ACT --> BKP

    DB -- "SQLite" --> APPDB
    KTOOLS -- "FTS5 queries" --> IDX
    KTOOLS --> NOTESPY
    NOTESPY -. "read; not used by judging" .-> Notes
    BUILD -- "writes" --> IDX
    MCP -- "reuses TOOLS" --> KTOOLS
```

### Files behind diagram A

| File | What it does | Owner |
|---|---|---|
| `run_agent.py` | Entry point Air starts; keeps real stdout for ACP only, logs to `data/logs/agent.log` | P1 |
| `interface/jsonrpc.py` | JSON-RPC 2.0 over stdio lines; request/response matching both directions | P1 |
| `interface/acp_server.py` | ACP methods (`initialize`, `session/new`, `session/prompt`, `session/cancel`); translates brain events to `session/update`; permission gate (`session/request_permission`); picks the brain via `AGENT_BRAIN` | P1 |
| `interface/render.py` | Turns a verdict/alert into the same Markdown card for SAFE/REVIEW/DANGEROUS: 🔴🟡🟢 header + file, table (Decided by, Score, Technique), "What it means" (one sentence), Evidence as code, Sources as file § section, Recommended action | P1 |
| `brain/plan.py` | `PlanTracker`: emits `plan` events (Read change, Classify, Investigate, Validate, Ask operator); `acp_server` sends them as ACP `plan` updates. `acp_server` also advertises `/watch /status /report` via `available_commands_update` after `session/new` | P3 / P1 |
| `dashboard/` | **Process C, read-only:** `python -m dashboard` serves `http://127.0.0.1:8765` (stdlib `http.server`, one inline HTML page, no internet). `state.py` reads `data/app.db` with `PRAGMA query_only=ON` and builds `/api/state` (counters, file tiles, timeline with detail, audit tail); the page polls every 2 s. No write endpoints (POST = 405); approvals stay in Air | new |
| `interface/audit.py` | Writes permission audit rows through `sensing.db.audit` (log-only fallback) | P1 |
| `brain/api.py` | `Brain`: `/watch` loop, chat routing (regex then free-chat tool loop), permission flow, executes approved actions | P3 |
| `brain/judge.py` | `judge_change`, hybrid routing: encrypted file → rules; classifier ≥ 0.85 DANGEROUS / ≤ 0.15 SAFE (LLM only explains); otherwise the tool-calling agent; REVIEW if the model is down or validation fails twice | P3 |
| `brain/classifier/` | Trained per-line attack classifier (`model.json`, pure Python): `predict_change` returns per-hunk and per-line P(attack), technique, runner-up | P3 |
| `brain/registry.py` | Tool table + `dispatch` (emits tool events, audits every call), `submit_verdict`, `RunContext`; adds `classify_change` and the read-only `get_related_changes` | P3 |
| `brain/validate.py` | Verdict validation (evidence in hunk, sources seen, hunk ids, DANGEROUS needs evidence + source, agent SAFE needs evidence), `normalise`, `forced_review` | P3 |
| `brain/llm.py` | Async Ollama client, tool-call parsing, warmup, `LLMUnavailable` | P3 |
| `brain/backend.py` | Resolves real `sensing`/`knowledge` modules, falls back to `_stubs`/`fake_tools` | P3 |
| `brain/prompts.py`, `brain/_config.py` | Agent system prompt + the compact diff-with-scores message; config loader with defaults | P3 |
| `brain/eval_demo.py` | Real end-to-end evaluation (watcher + `run_agent.py` + Ollama) → `brain/eval_results.md` | P3 |
| `sensing/watcher.py` | Process A main loop: detect → debounce → `process_path` → save change; heartbeat; periodic DB backup | P2 |
| `sensing/diffing.py` | Shannon entropy, encryption heuristic, hunk building, `build_event` | P2 |
| `sensing/baseline.py` | Initial snapshot, known-good file backups, content snapshots | P2 |
| `sensing/backup.py` | Timestamped `app.db` copies with pruning and optional external mirror | P2 |
| `sensing/db.py` | Schema + every SQL helper (changes, verdicts, audit, baseline, backups, heartbeat) | P2 |
| `sensing/tools.py` | `list_pending_changes`, `get_change`, `get_file_history`, `get_status` | P2 |
| `sensing/actions.py` | `preview`, `revert_hunks`, `restore_file`, `accept_change`; update the baseline so the watcher doesn't re-detect | P2 |
| `knowledge/tools.py` | `search_playbooks`, `get_technique` (and `get_change_notes`, which judging no longer uses) | P4 |
| `knowledge/notes.py` | Parses `change_notes.md` (`date \| who \| target \| text`) | P4 |
| `knowledge/build_index.py` | Builds `index.db` from MITRE ATT&CK JSON + `runbooks/*.md` | P4 |
| `knowledge/mcp_server.py` | Exposes the same 3 tools over MCP stdio (not used by Process B) | P4 |
| `contracts/config.py` | Shared `load_config()` → absolute `Path`s | shared |

### Flagged on diagram A

- ⚠️ **"A → B only via SQLite" is looser in practice.** Process B imports `sensing.db`, `sensing.tools` and `sensing.actions` directly and runs them in-process. Only A↔B is decoupled (through `app.db` and the protected files). B also writes to the protected folder and the backup folder when it reverts.
- ⚠️ **A second SQLite file exists:** `knowledge/data/index.db` (read-only FTS5 index). CONTRACTS only mentions `app.db`.
- ⚠️ **`contracts/types.py` does not exist** (CONTRACTS §1 lists it). `contracts/` has `config.py` and `fixtures/`.
- ⚠️ **Default brain is `mock`:** `make_brain` falls back to `AGENT_BRAIN=mock`. The real brain runs only because `acp.json` sets `AGENT_BRAIN=real`.
- **Dev/test-only, not on the runtime path:** `interface/mock_brain.py`, `interface/echo_brain.py`, `interface/test_client.py`, `interface/dev_fixtures/`, `brain/_stubs.py` and `brain/fake_tools.py` (used only if `AGENT_TOOLS=fake` or an import fails), `brain/cli.py`, `brain/eval.py`, `brain/smoke_test.py`, `sensing/dev_poke.py`, `sensing/make_fixtures.py`, `knowledge/scenario/`.
- **Optional:** `knowledge/mcp_server.py` is a standalone MCP server for other agents in Air.
- **`/report`** in `brain/api.py` now calls `sensing.export_audit.build_report` and writes `data/reports/audit_<ts>.md`.
- **Third process:** `python -m dashboard` (Process C) only reads `data/app.db`; it never talks to A or B. `start_demo.ps1` starts Ollama, A and C.
- **Watcher mode:** `watchdog` is not installed in the venv, so the watcher polls every 1 s (seen in `data/logs/watcher.log`).
- **Config defaults differ:** `brain/_config.py` defaults `num_ctx` 8192 and `ollama_keep_alive` "10m"; `config.json` overrides them to 4096 and "2h".

---

## B. Sequence: one change, save → revert

Example: a key is appended to `demo/protected/ssh/authorized_keys` while `/watch` is running.

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant Air as JetBrains Air
    participant FS as protected files
    participant W as watcher.py (Process A)
    participant DB as sensing/db.py + app.db
    participant ACP as acp_server.py
    participant BR as brain/api.py
    participant J as judge.py + registry.py
    participant K as knowledge tools
    participant LLM as Ollama qwen3.5:4b
    participant ACT as sensing/actions.py

    Note over Air,BR: Earlier: Op types /watch. ACP session/prompt calls Brain.watch, which polls every 2 s.
    Op->>FS: save file (append ssh key)
    W->>FS: scan: mtime/size changed, mark dirty
    W->>W: wait for quiet period, then process_path
    W->>DB: baseline lookup, read known-good backup
    W->>W: build_event: entropy, hunks (diffing.py)
    W->>DB: save_change (status pending) + audit change_detected
    loop every 2 s
        BR->>DB: list_pending_changes, claim_pending (pending to processing)
    end
    DB-->>BR: change chg_N
    BR->>J: judge_and_act, then judge_change
    J->>DB: get_change (tool_called audited, tool_start/tool_end events)
    alt looks_encrypted
        J->>K: search_playbooks + get_technique T1486
        J->>J: DANGEROUS verdict in code (decided_by rules), no classifier, no LLM
    else normal text change
        J->>J: classify_change: score every changed line, overall = worst hunk
        alt overall at least 0.85 or at most 0.15
            J->>K: get_technique(predicted technique) as the cited source (DANGEROUS only)
            J->>LLM: one call, no tools: 1-2 sentence explanation (template sentence if the model is down)
            J->>J: verdict decided_by classifier, validated by code
        else middle band
            J->>LLM: compact diff + per-line scores, predicted technique and runner-up
            loop up to max_agent_steps
                LLM-->>J: tool calls: search_playbooks, get_technique, get_file_history, get_related_changes
                J->>K: knowledge tools (index.db)
                J->>DB: sensing tools (history, related changes)
            end
            LLM-->>J: submit_verdict
            J->>J: validate_verdict: evidence in hunk, sources seen, DANGEROUS needs evidence + source
            Note over J: invalid once: errors go back for one retry. Invalid twice: REVIEW, ask_human
            Note over J: Ollama down: REVIEW decided_by rules
        end
    end
    J->>DB: save_verdict, audit verdict_saved, set_change_status judged
    J-->>ACP: emit verdict event then alert event
    ACP-->>Air: session/update (card: DANGEROUS, decided by, reason, evidence, sources)
    BR->>ACT: preview(chg_N, revert_hunks)
    ACT-->>BR: path, old_text, new_text
    BR->>DB: audit permission_requested
    BR->>ACP: ask_permission(request)
    ACP->>DB: audit permission_requested (duplicate row, ACP side)
    ACP->>Air: session/request_permission (diff + Approve / Reject)
    Air->>Op: show diff (Approve / Keep as is / Reject and stop)
    Op->>Air: click Approve
    Air-->>ACP: outcome selected approve
    ACP->>DB: audit permission_answered (actor operator)
    ACP-->>BR: "approved"
    BR->>DB: audit permission_answered (actor operator)
    BR->>ACT: revert_hunks(chg_N, hunk_ids)
    ACT->>DB: backup_db before_revert
    ACT->>FS: atomic_write reverted content
    ACT->>DB: set baseline, status reverted, audit hunks_reverted
    BR-->>ACP: emit text "Reverted 1 hunk(s)"
    ACP-->>Air: session/update (completed) + text
    W->>FS: next scan sees new mtime
    W->>DB: sha equals baseline, nothing new reported
```

### Files behind diagram B

| File | Role in this flow | Owner |
|---|---|---|
| `sensing/watcher.py` | Steps 2-6: poll/dirty/debounce, `process_path`, saves the change | P2 |
| `sensing/diffing.py` | Entropy, encrypted-look heuristic, hunks | P2 |
| `sensing/db.py` | Persists changes/verdicts/audit; `claim_pending` marks processing | P2 |
| `sensing/tools.py` | Brain-facing `list_pending_changes`, `get_change` | P2 |
| `brain/api.py` | Watch loop, offers the action, asks permission, executes it, audits both sides | P3 |
| `brain/judge.py` | Hybrid routing: rules, classifier, agent (see diagram A) | P3 |
| `brain/registry.py` | Every tool call: events + `tool_called` audit; `submit_verdict` validation and save | P3 |
| `brain/validate.py` | Rejects verdicts citing unseen sources, evidence not in a hunk, or DANGEROUS without evidence and a source | P3 |
| `brain/llm.py` | Ollama HTTP, `llm_called` data (latency, tokens) | P3 |
| `knowledge/tools.py` | FTS5 playbook/technique lookups | P4 |
| `interface/acp_server.py` | Holds the verdict until the alert arrives, renders the card, runs the permission request, treats cancel/timeout as rejected | P1 |
| `interface/render.py` | Card text | P1 |
| `sensing/actions.py` | `preview`, `revert_hunks`; updates the baseline so the watcher stays quiet | P2 |

### Flagged on diagram B

- **Permission audit rows are written once:** `Brain.audits_permissions = True`, so the interface skips its own copy (fixed in b5e4762).
- ⚠️ **Status values go beyond the contract:** `claim_pending` moves `pending` to `processing`, and `watch()` resets stuck `processing` rows when it starts. A change is also closed as `reverted` by the watcher if the file returns to baseline before anyone judges it.
- ⚠️ **Verdict card is built in the interface**, not the brain. The interface holds back the `verdict` event until the `alert` event arrives, so the card can show the file path.
- **Three deciders, not one:** rules (encrypted), classifier (clear-cut scores) and the agent (middle band). CONTRACTS §6a describes the routing. The classifier and `get_related_changes` live in `brain/`, not in P2/P4 folders.
- ⚠️ **Free chat** (`handle_prompt`) goes beyond the contract: regex routing (judge/revert/status), otherwise an LLM tool loop with up to 8 steps.
- **Actions done by the brain write their own audit rows** in `sensing.actions` (`actions_self_audit=True`). The brain's own copy of those rows (`brain/api.py` `_execute`) is only used with the stub backend.
- **`auto_accept_ours`** (config key name kept) is off by default. If true, a high-confidence SAFE verdict is accepted without asking.
- **Change notes** are no longer an input to any verdict (the file and the tool remain).
