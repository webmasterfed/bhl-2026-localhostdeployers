# Interface (P1) — how it works

Open this file with **Cmd+Shift+V** in VS Code for a nicer preview.
It maps every file in `interface/` to what it does, in build order.

## The big picture

```
JetBrains Air ──stdin──▶ run_agent.py ──▶ jsonrpc.py ──▶ acp_server.py ──▶ Brain
      ▲                                                       │
      └──────────────stdout (one JSON per line)◀──────────────┘
```

* **Air** starts our program and talks to it through stdin/stdout.
* Every message is **one line of JSON** (JSON-RPC 2.0).
* We are a **translator**: Air's messages → calls to the Brain;
  the Brain's events → messages Air can show.
* The Brain is swappable: `AGENT_BRAIN=echo` (now), `mock` (Part 5),
  `real` (P3's brain, at M1).

## Files

| File | Part | What it does |
|---|---|---|
| `../run_agent.py` | 1 | Entry point Air runs. Protects stdout, sets up logging, starts the server. |
| `jsonrpc.py` | 2 | The "wire": reads/writes JSON lines, matches answers to questions. |
| `acp_server.py` | 2 | The 4 ACP methods + session state. |
| `echo_brain.py` | 2 | Temporary brain that repeats your message. |
| `test_client.py` | 2 | Fake Air for the terminal. Lets us test without the IDE. |
| `mock_brain.py` | 5 | (todo) Replays canned events, asks one permission, alerts in /watch. |
| `render.py` | 8 | (todo) Turns a verdict into a short 🔴/🟡/🟢 card. |
| `README.md` | 9 | (todo) How to connect Air. |

## Part 1 — `run_agent.py`: keep stdout clean

stdout is a private channel to Air. One stray `print("hi")` → Air gets a
line that is not JSON → connection breaks.
So we keep the real stdout only for the protocol writer
(`protocol_out = sys.stdout.buffer`) and point `sys.stdout` at stderr.
Now any `print()` anywhere in the project goes to stderr, harmlessly.
Logs go to `data/logs/agent.log` (+ stderr).

## Part 2 — `jsonrpc.py` + `acp_server.py`: talking ACP

**Three kinds of messages** (see the top of `jsonrpc.py`):

| Kind | Has `id`? | Needs answer? | Example |
|---|---|---|---|
| request | yes | yes | `initialize`, `session/prompt` |
| notification | no | no | `session/cancel`, `session/update` |
| response | yes | — | `{"id": 5, "result": …}` |

**Requests go both ways.** Air asks us (`session/prompt`), and we ask Air
(`session/request_permission`, Part 7). For our own questions,
`Connection.request()` gives the message a new id, stores a *Future* in
`_pending[id]`, and waits. When the answer with that id arrives, `_dispatch`
puts the result into the Future and the waiting code continues.

**Each incoming request runs in its own task.** A `/watch` turn can run
for minutes. Meanwhile Air must still be able to send `session/cancel`,
so we never handle messages one-after-another-and-wait.

**The 4 methods** (`AcpAgent` in `acp_server.py`):

1. `initialize`: handshake. We say "protocol v1, text only, no login".
2. `session/new`: a new chat tab. We create a `Session` (id, cancel flag, running task).
3. `session/prompt`: the operator typed something.
   - join all text blocks → `text`
   - starts with `/watch`? → `brain.watch(...)`, else `brain.handle_prompt(...)`
   - the brain calls `emit(event)` → we send `session/update` → Air shows it
   - when the brain returns, we answer with `{"stopReason": "end_turn"}` (or `"cancelled"`)
4. `session/cancel`: the operator pressed Stop. We set the session's cancel flag,
   give the brain 2 s to stop by itself, then force-stop it. The prompt still gets
   its answer: `stopReason: "cancelled"`.

**Try it:**
```
.venv/bin/python interface/test_client.py "hello"
.venv/bin/python interface/test_client.py "/watch" --cancel-after 3
```

## Words you'll hear

* **ACP** (Agent Client Protocol): the rules for how an IDE (Air) and an AI agent talk.
* **stdio**: stdin + stdout, the pipes between two programs.
* **JSON-RPC**: "call a function by sending JSON": method name + params, get a result back.
* **session/update**: how we stream text, tool activity and alerts to Air while a turn runs.
* **stopReason**: why a turn ended (`end_turn` = finished normally, `cancelled` = Stop pressed).
