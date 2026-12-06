# P3 — Brain (agent loop + local LLM + verdict validation)

> Status: this plan was written first; the as-built design is in `../contracts/CONTRACTS.md` §6/§6a and `ARCHITECTURE_MAP.md`. Vocabulary below is updated to SAFE / REVIEW / DANGEROUS.
>
> For your Claude Code / Codex session: load `../contracts/CONTRACTS.md` + this file. Work only in `brain/`. Until M1 use fake tools built from `contracts/fixtures/`.

## Your goal
Given changes and operator questions, the brain calls tools, asks the LLM to judge each change as **SAFE / REVIEW / DANGEROUS** (hybrid: rules, then a trained classifier, then a tool-calling agent; change notes are no longer an input), validates the result (no invented lines, no invented sources), asks for permission, and executes approved actions.

## Model setup (do this first)
- Install Ollama, `ollama pull qwen3.5:4b` (~3.4 GB). Fallbacks: `qwen3:4b`, then `qwen3.5:2b` if too slow. Teammates with ≥ 32 GB RAM or a GPU can try `qwen3.5:9b`.
- Call with `"think": false` (faster, cleaner tool calls) and `options` from `config.json` (`num_thread: 4` leaves CPU for development; `num_ctx: 8192`).
- **Smoke test in hour 1:** one tool, one question → does `message.tool_calls` come back as structured calls? If not, switch to `qwen3:4b` immediately.
- Unsloth is for fine-tuning; not needed. Use the official Ollama library tag (it ships the correct tool-call template).

## Deliverables up to M1
1. `brain/llm.py` — thin Ollama `/api/chat` client (non-streaming is fine for tool steps).
2. `brain/registry.py` — merges `sensing.tools.TOOLS`, `knowledge.tools.TOOLS`, own `submit_verdict`; converts to Ollama tool schema; dispatches calls; emits `tool_start/tool_end`.
3. `brain/fake_tools.py` — same names/schemas, return fixture JSON (switch via `AGENT_TOOLS=fake|real`).
4. `brain/prompts.py` — system prompts.
5. `brain/validate.py` — verdict validation (§6 rules).
6. `brain/api.py` — `Brain` class exactly as §8.
7. Fixtures for P1: `verdict_theirs.json`, `brain_events.jsonl`, `permission_request.json` (**push in hour 1**, hand-written).
8. `brain/cli.py` — run the brain in a terminal without ACP (prints events, asks y/n for permission).

## Step-by-step

### Step 1 — Ollama client
Request:
```json
POST /api/chat
{"model":"qwen3.5:4b","messages":[…],"tools":[…],"stream":false,"think":false,
 "options":{"num_ctx":8192,"num_thread":4,"temperature":0.2},"keep_alive":"10m"}
```
Tool schema per tool: `{"type":"function","function":{"name":…,"description":…,"parameters":{…}}}`.
Response: `message.content` (text) and/or `message.tool_calls: [{"function":{"name":…,"arguments":{…}}}]`.
Append the assistant message, then for each call: `{"role":"tool","tool_name":<name>,"content":<json string>}`.
Timeout 120 s; on connection error emit `{"type":"text","text":"⚠️ Local model unavailable — showing raw detections."}` and fall back to listing changes without verdicts.

### Step 2 — the loop (`run_loop(messages, emit, max_steps)`)
```
for step in range(max_agent_steps):
    resp = llm.chat(messages, tools)
    if resp has tool_calls: execute each (emit tool_start/tool_end), append results, continue
    else: final text → emit {"type":"text"} → break
```
- Guard against repeated identical calls (same name+args twice in a row → stop & answer).
- Truncate big tool results (hunks > 60 lines) before sending to the LLM.
- Audit `llm_called`, `tool_called` via `sensing.db.audit` (stub until P2 ships) with the exact `details` keys from contracts §9 (black-box mode: tool args, latency, model, token counts from Ollama's `prompt_eval_count`/`eval_count`).

### Step 3 — judging a change (core, `judge.py`)
`judge_change(change_id, emit)` is a hybrid pipeline (small models do better with a guided path):
1. Code fetches `get_change`.
2. `looks_encrypted` → DANGEROUS, `decided_by: rules`, technique T1486, action `restore_file` (still fetch the T1486 source for citation); no classifier, no LLM.
3. Otherwise the trained classifier (`brain/classifier`) scores every changed line; overall = worst hunk. Score at or above 0.85 → DANGEROUS, at or below 0.15 → SAFE, both `decided_by: classifier`; the LLM only writes a 1-2 sentence explanation (template sentence if the model is down).
4. Middle band → the **agent** (LLM + tools `search_playbooks`, `get_technique`, `get_file_history`, `get_related_changes`) must end with `submit_verdict`. Loop guards: an identical repeated call stops the loop, `get_related_changes` is allowed once, and a step/time budget forces a final submit.
5. `validate.py` checks the verdict; invalid once → the agent gets the errors for one retry; invalid twice or model down → REVIEW / `ask_human`.
6. Save via `sensing.db.save_verdict`, set status `judged`, emit `verdict` + `alert`.

System prompt essentials (keep it short, 4B model): quote evidence exactly from the hunks, cite only sources returned by tools, an addition with no sign of attack is REVIEW, never DANGEROUS; always finish by calling `submit_verdict`.

### Step 4 — validation (`validate.py`, pure functions, unit-tested)
- `evidence[i].text` ∈ texts of `hunks[hunk_id].lines` (exact or whitespace-normalised).
- `sources[i]` ∈ set of `(source_file, section)` returned by search/technique tools **in this run** (track them in a run context).
- `recommended_action.hunk_ids` ⊆ hunk ids of the change.
- DANGEROUS requires ≥ 1 evidence line (waived for encrypted files) and ≥ 1 source; an agent SAFE requires ≥ 1 evidence line; an agent DANGEROUS must cite a line the classifier scored ≥ 0.5.
- A classifier SAFE/DANGEROUS verdict quotes the lines the classifier scored (see CONTRACTS §6).

### Step 5 — actions with permission
After a verdict with action `revert_hunks`/`restore_file`/`accept`:
1. `p = sensing.actions.preview(change_id, action)`.
2. Build §8 request dict (`title`, `explanation` = one line from reason + technique).
3. `answer = await ask_permission(req)`; audit request + answer.
4. If approved → call the action, emit result text. If rejected → leave status `judged`, emit "Kept as is."
- SAFE + `accept` with high confidence may auto-accept **only if** `config.auto_accept_ours` is true (default false).

### Step 6 — `handle_prompt` (operator questions)
Free agent loop with all LLM tools + system prompt "You are a security assistant for an offline machine… answer briefly, cite sources, never invent". Examples to support:
- "What changed in the last hour?" → `list`/`get_file_history`/`get_status`
- "Is the crontab change ours?" → judge pipeline for that change
- "Judge all pending" → runs `judge_change` for each pending change
- "Revert chg_12" → permission flow

### Step 7 — `watch`
Loop until `cancelled`: every 2 s `list_pending_changes`; for each → `judge_change` → permission flow. Emit a heartbeat text at most every 5 minutes, and only when the pending count changed ("👁 watching — 2 pending"). Slash commands advertised to Air: `/watch`, `/status`, `/report`.

### Step 8 — tests
- validator unit tests with fixture verdicts (valid, fake evidence, fake source).
- golden scenario (with real model, P4's scenario): legit port change → SAFE; extra SSH key → DANGEROUS; encrypted file → DANGEROUS. Track accuracy in `brain/eval_results.md`.

## Interfaces you depend on
- P2: `sensing.tools.TOOLS`, `sensing.actions.*`, `sensing.db.*` — fake until delivered.
- P4: `knowledge.tools.TOOLS` — fake until delivered.
- P1 calls your `Brain` — match §8 exactly.

## M1 integration (19:30)
Minimal path must work even if the LLM verdict is crude: real watcher change → `judge_change` → verdict → `ask_permission` → `revert_hunks`.

## After M1
- Prompt tuning on the full scenario; measure latency per verdict (target < 30 s on i5 CPU).
- Write `brain/eval_results.md`: per scenario step → expected vs actual verdict, latency, model, hardware (i5-11300H, 16 GB, CPU only). This is the evidence for the "practical use on limited hardware" criterion (20%) — P4 puts it on a slide.
- Test the whole flow **with Wi-Fi off** at least once before M2.
- `/report`: incident report markdown from `audit_log` + verdicts.
- Optional: batch several small changes into one LLM call.
