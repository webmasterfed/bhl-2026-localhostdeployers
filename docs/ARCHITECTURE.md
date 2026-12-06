# Architecture

Everything runs locally on one laptop. Plain code does the always-on work cheaply, and the language model
wakes up only when the watcher detects a change.

```
                         ┌───────────────────────────┐
                         │  Operator (JetBrains Air) │  asks, decides, approves
                         └─────────────┬─────────────┘
                                       │ ACP over stdio
┌─ Process B: python run_agent.py ─────┼────────────────────────────────────────┐
│                         ┌────────────▼────────────┐                           │
│                         │ ACP server  (interface/)│ chat, /watch, approvals   │
│                         └────────────┬────────────┘                           │
│                         ┌────────────▼────────────┐      ┌──────────────────┐ │
│                         │ Agent loop  (brain/)    │◄────►│ Tools            │ │
│                         │ asks LLM, runs tools,   │      │ sensing/tools.py │ │
│                         │ validates verdicts      │      │ knowledge/tools.py│ │
│                         └────────────┬────────────┘      └──────────────────┘ │
│                         ┌────────────▼────────────┐                           │
│                         │ Local LLM (Ollama)      │ wakes only on a trigger   │
│                         └─────────────────────────┘                           │
└───────────────────────────────────────┬───────────────────────────────────────┘
                                        │ SQLite only (data/app.db, WAL)
┌─ Process A: python -m sensing.watcher ┴───────────────────────────────────────┐
│ watches demo/protected/ → hashes, entropy, diff hunks, backups → table changes│
└───────────────────────────────────────────────────────────────────────────────┘

Local data (offline):
  Files            demo/protected/              watched folder
  Change notes     demo/change_notes.md         optional, not used by verdicts
  Backups          data/backups/                clean copies (before every revert)
  Database         data/app.db                  changes, verdicts, audit log (black box)
  Playbooks        knowledge/data/index.db      MITRE ATT&CK + own runbooks (FTS5)
```

| Folder | Owner | Role |
|---|---|---|
| `interface/` | P1 | ACP server for JetBrains Air: chat, `/watch` mode, permission prompts with before/after diff |
| `sensing/` | P2 | Watcher, SQLite DB, backups, diff hunks, revert/restore actions |
| `brain/` | P3 | Hybrid judge (rules, classifier, agent), prompts, verdict validation |
| `knowledge/` | P4 | Runbooks, MITRE index, demo scenario (change notes optional) |
| `dashboard/` | – | Read-only situation-room web page (`python -m dashboard`, a third process) |

## Data flow for one change

1. **Detect.** The watcher sees a modified file in `demo/protected/`. It stores a change event with diff hunks,
   hashes, entropy and a backup id in `data/app.db` (status `pending`). The watcher has no LLM.
2. **Triage.** In `/watch` mode the agent picks up pending changes. Code decides the easy cases first:
   - a file that looks encrypted is `DANGEROUS` (T1486) by rule,
   - a trained classifier scores every changed line: at or above 0.85 `DANGEROUS`, at or below 0.15 `SAFE`
     (the LLM only writes the explanation).
3. **Investigate (middle band only).** A tool-calling agent uses `search_playbooks`, `get_technique`,
   `get_file_history` and `get_related_changes` (at most once), then calls `submit_verdict` with a verdict
   (`SAFE` / `REVIEW` / `DANGEROUS`), evidence lines, sources and a recommended action. Loop guards (a repeated call,
   a step limit, a time budget) force a final submit, otherwise the verdict is `REVIEW`.
4. **Validate (anti-hallucination).** Code checks the verdict before saving it:
   - every evidence line must appear verbatim in the hunks,
   - every source must have been returned by a knowledge tool in this run,
   - hunk ids must exist, and `DANGEROUS` needs evidence plus a source.

   If any check fails, the verdict becomes `REVIEW` with the action `ask_human`.
5. **Alert.** Air shows a verdict card: green, yellow or red, with the reason and citations (`file › section`).
6. **Approve and act.** For `revert_hunks` / `restore_file` the operator sees a before/after diff and approves or rejects it.
   On approval only the malicious hunks are reverted. A backup is taken first, and the new state becomes the baseline,
   so the revert itself is not reported as a new change.
7. **Audit.** Every LLM call, tool call (with exact arguments), verdict and permission answer is written to `audit_log`.

## Design decisions

- **Two processes, one SQLite file.** The watcher keeps running if the agent crashes. There are no sockets or HTTP,
  so nothing is listening on the network.
- **Hunk-level revert.** The attacker's line is removed and the team's legitimate edits in the same file are kept.
- **Content, not claims.** Verdicts depend on what the lines do, never on who says they made the change, so a forged note cannot make an attack look safe.
- **Knowledge as tools, not training.** The LLM looks things up and must cite them. A new runbook is one `.md` file
  plus an offline rebuild, and a new tool is one dict in a `TOOLS` list.
- **Small local model** (`qwen3.5:4b` via Ollama), sized for an i5 / 16 GB laptop. It runs on the CPU, and a small
  GPU (measured: GTX 1650 4 GB) makes verdicts faster.
