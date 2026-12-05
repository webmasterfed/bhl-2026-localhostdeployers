# Interface (P1): connect the agent to JetBrains Air

Our agent speaks ACP (Agent Client Protocol) over stdio. JetBrains Air
starts `run_agent.py` and talks to it through stdin/stdout.
How the code works: see [HOW_IT_WORKS.md](HOW_IT_WORKS.md).

## 1. Python environment (once)

Python 3.11+ is required (macOS `/usr/bin/python3` is 3.9: use Homebrew's).

```bash
cd bhl-2026-localhostdeployers
python3.12 -m venv .venv          # Windows: py -3.12 -m venv .venv
```
The interface uses only the standard library: no `pip install` needed.

## 2. Test without the IDE

```bash
.venv/bin/python interface/test_client.py "What happened?"           # full demo turn
.venv/bin/python interface/test_client.py "x" --answer reject         # operator rejects
.venv/bin/python interface/test_client.py "/watch" --cancel-after 15  # watch mode + Stop
.venv/bin/python -m unittest discover -s interface/tests -t .         # automated tests
```

## 3. Register in JetBrains Air

1. Open Air's `acp.json`: agent picker → **Manage Agents** → **Edit acp.json**.
   The **Air app** keeps it in its own settings folder (macOS:
   `~/Library/Application Support/JetBrains/Air/acp.json`); `~/.jetbrains/acp.json` is only read by
   the Air plugin inside other JetBrains IDEs.
2. Copy the `"Change Judge"` entry from [`config/acp.json.example`](../config/acp.json.example)
   into it and replace both `/ABS/PATH/TO/...` with **absolute** paths
   (Windows: `...\\.venv\\Scripts\\python.exe`, double backslashes in JSON).
3. Make sure the file is valid JSON, then **quit and reopen Air** (it reads the agent list at start).
4. Open the AI chat, pick **Change Judge**, type a message or `/watch`.
5. Agent missing or silent? Use **Get ACP Logs** in Air and check `data/logs/agent.log`.

## Settings (the `env` block in acp.json)

| Variable | Values | Meaning |
|---|---|---|
| `AGENT_BRAIN` | `mock` (default), `real`, `echo` | `mock` replays the recorded demo; `real` uses `brain/api.py` (P3) |
| `ACP_DIFF_STYLE` | `diff` (default), `text` | `text` sends the approval diff as a plain unified diff, if Air does not render `diff` content |
| `MOCK_DELAY` | seconds, default `0.2` | pause between mock events |
| `MOCK_ALERT_EVERY` | seconds, default `10` | extra mock alert interval in `/watch` |
| `AGENT_LOG_LEVEL` | `INFO`, `DEBUG` | `DEBUG` logs every protocol message |

## What the operator sees

* Text streams in as the agent works; each tool call shows with its status.
* Each verdict is a short card: 🔴 THEIRS / 🟡 UNEXPLAINED / 🟢 OURS, the reason,
  evidence (hunk + text), sources (file § section · MITRE ID), matched notes, recommended action.
* Before any revert, a prompt with the before/after diff: **Approve**, **Keep as is (keep watching)**
  or **Reject and stop**. Air cancels the whole turn after a Reject, which ends `/watch`; use
  *Keep as is* to leave the file alone and go on watching. Stop or no answer = rejected.
  Every request and answer goes to the audit log once.
* `/watch` keeps the turn open and streams alerts until **Stop**.

## For the other teams

* **P3 (brain):** implement `brain/api.py: Brain` exactly as in `00_CONTRACTS.md` §8,
  then set `AGENT_BRAIN=real`. Return `"end_turn"` / `"cancelled"`; never print to stdout.
* **P2 (sensing):** when `sensing/db.py` has `audit()`, permission decisions are written
  to `audit_log` automatically (`interface/audit.py` picks it up).
