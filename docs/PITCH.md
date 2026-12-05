# Pitch: 5 minutes + 3 minutes Q&A

Slides are due by email to katarzyna.kowalska@best.pw.edu.pl by **Sun 11:45** (subject `[BHL][AI][Team name]`).
Fill in the numbers marked **⟨…⟩** from `brain/eval_results.md` after M2.

## Slide plan (≈ 5:00)

| # | Slide | Time | Content / what to say |
|---|---|---|---|
| 1 | **Title**: Aegis, "Was this change ours or theirs?" | 0:15 | Offline AI agent for file integrity during a cyberattack. Team name, 4 people. |
| 2 | **Problem** | 0:30 | An attack is underway and the network is cut: no cloud SOC, no internet, no ChatGPT. Files are changing. Some changes are the team's emergency fixes, some are the attacker's. Under time pressure nobody knows which is which (information chaos). |
| 3 | **Our answer** | 0:20 | A local agent watches critical files. It compares every change with the team's own change notes and with security knowledge, then says OURS / UNEXPLAINED / THEIRS, with evidence and citations. It reverts only the attacker's lines, and only after the operator approves. |
| 4 | **Live demo** (Wi-Fi off) | 2:00 | See demo script below: steps 1 → 3 → 7. |
| 5 | **Architecture** | 0:30 | Diagram from `docs/ARCHITECTURE.md`. Plain code is always on and cheap. The LLM wakes only when the watcher triggers. Two processes share only one SQLite file, so nothing listens on the network. ACP over stdio into JetBrains Air. |
| 6 | **Trust: why you can rely on it** | 0:30 | (1) Validated citations: every evidence line must appear verbatim in the diff, and every source must have been returned by a tool. Otherwise the verdict is downgraded to UNEXPLAINED. (2) Black box: every LLM call and tool call is logged with exact arguments. (3) Backup before every revert. (4) Nothing changes without the operator's approval and a before/after diff. |
| 7 | **Works on weak hardware** | 0:25 | qwen3.5:4b on an i5-11300H with 16 GB RAM, CPU only. Latency per verdict ⟨x s⟩ median. Scenario accuracy ⟨n/8⟩ steps correct. Idle cost: watcher only, about 0 % CPU. |
| 8 | **Data** | 0:15 | MITRE ATT&CK v20.1 (706 techniques, STIX), 5 own runbooks, synthetic demo server with an 8-step attack (safe, private, with known correct answers). Details in `docs/DATASETS.md`. |
| 9 | **Extensible / what's next** | 0:15 | New runbook = drop a `.md` file and rebuild offline. New tool = one dict. The knowledge base is also an MCP server, so any agent in Air can use it. Next: more file types, voice alerts, a fleet of hosts. |
| (10) | **Hardware & offline** | – | *Only if any part ran on a stronger machine:* say so, and that it runs fully offline on adequate hardware (PDF requirement). |

## Demo script (Wi-Fi OFF)

Preparation, before going on stage:
```powershell
python -m knowledge.scenario.run_demo --reset      # with the watcher stopped
```
Then reset P2's DB/baseline, start `ollama serve`, start `python -m sensing.watcher`, open Air and type `/watch`.
Turn Wi-Fi **off** and show it on screen.

| Step | Command (second terminal) | What the audience sees | Say |
|---|---|---|---|
| 1 | `python -m knowledge.scenario.run_demo --step 1` | 🟢 OURS: config port 80 → 8080, matched note_1 (Marek) | "A legitimate emergency fix. It is in the change notes, so it's ours." |
| 3 | `python -m knowledge.scenario.run_demo --step 3` | 🔴 THEIRS: `root@kali` key, cites `persistence-ssh-keys.md › ## 2. Response` + T1098.004 | "Nobody announced this key. The agent cites the exact runbook section." Approve the revert → only the attacker's line disappears. |
| 7 | `python -m knowledge.scenario.run_demo --step 7` | 🔴 THEIRS: procedures.txt encrypted (entropy 4.8 → 7.9), T1486, restore_file | "Ransomware. The file is restored from backup after one click." |

If time allows, show the black box: the audit log with tool arguments.
**Fallback:** if the live demo fails, play the backup video immediately and don't debug on stage.

## Likely jury questions

1. **Why an LLM and not simple rules?**
   Rules can flag "a line was added to authorized_keys", but they cannot read the team's free-text notes
   ("added backup user key for Ania") and decide whether they explain *this* change. Matching human intent to diffs
   is a language task. The rules part stays in plain code (entropy, hashes, diff), and the LLM is used only for
   judgment. Encrypted files are flagged by code even without the LLM.

2. **What if the model is wrong or hallucinates?**
   Three layers. (1) Validation: evidence must be quoted verbatim from the diff, sources must come from our tools,
   and note ids must exist. If not, the verdict becomes UNEXPLAINED / ask_human. (2) The model never acts alone:
   every revert needs operator approval with a before/after diff. (3) A backup is taken before every action, so a
   wrong revert can be undone. When unsure, the prompt makes it answer UNEXPLAINED.

3. **False positives: won't it flood the team with alerts?**
   Changes covered by a change note come back green (OURS). Unexplained but harmless changes are yellow, not red.
   Red needs both no matching note and an attack pattern from the runbooks or MITRE. Small changes within a few
   seconds are batched into one event, so one edit produces one alert, not ten.

4. **How do you add a new knowledge base?**
   Drop a markdown runbook with the same three headings into `knowledge/data/runbooks/` and run
   `python -m knowledge.build_index`. It takes seconds and works offline. For a completely new source, add a parser to
   `build_index.py`. Through the MCP server, other agents get the same knowledge without code changes.

5. **How many resources does it use?**
   When idle, only the watcher runs (file events plus hashing), and the LLM is not loaded. On a change, Ollama loads
   the 4B model (about ⟨x⟩ GB RAM), judges in ⟨x s⟩, and keeps it warm for 10 minutes. The knowledge index is about
   4 MB of SQLite. CPU only: no GPU needed.

Extra questions to prepare:
- *Why are the notes trusted? An attacker could write one too.* The notes file can be protected too. A note only
  explains a change if it matches the path and the content (one key announced, two added → THEIRS for the second).
  OURS still needs the operator to accept.
- *Why MITRE v20.1 IDs look different?* ATT&CK v20 renumbered some techniques (T1562.001 → T1685). We map
  revoked IDs automatically, because small models still know the old ones.

## Rehearsal checklist

- [ ] Full run twice with `--reset` between runs (watcher stopped while resetting, DB reset by P2).
- [ ] One run with **Wi-Fi off** from a cold start (Ollama not loaded yet), timing the first verdict.
- [ ] Record the backup video (steps 1, 3, 7 plus one approval) and keep it on the desktop, playable offline.
- [ ] Fill in ⟨…⟩ numbers from `brain/eval_results.md`.
- [ ] Export the slides to PDF as well as the editable file. Email them by Sun 11:45.
