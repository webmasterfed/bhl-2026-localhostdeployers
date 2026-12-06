# User guide: setup, demo and knowledge base

**An offline AI agent that watches important files and answers one question during a cyberattack: "Was this change ours or theirs?"**

When an attack cuts the network, there is no cloud SOC to call. Our agent runs fully on a laptop:
a watcher detects file changes, a small local LLM (Ollama) compares each change with what the team
wrote in its change notes, cites local runbooks and MITRE ATT&CK, and gives a verdict:
`SAFE`, `REVIEW` or `DANGEROUS`. With the operator's approval, the agent reverts only the malicious
part of the change. Everything happens inside JetBrains Air over ACP.

## Setup (once, while online)

```powershell
git clone https://github.com/webmasterfed/bhl-2026-localhostdeployers.git; cd bhl-2026-localhostdeployers
powershell -ExecutionPolicy Bypass -File scripts\prepare_offline.ps1    # Linux/macOS: sh scripts/prepare_offline.sh
```

`prepare_offline` creates `venv` (a `.venv` also works if you adjust the paths), installs `requirements.txt`, runs `ollama pull` for the model in `config.json`,
downloads MITRE ATT&CK and builds the knowledge index. After this, **no network is needed**.

## Run (offline)

1. Start Ollama (`ollama serve`, if it is not already running as a service).
2. Start the watcher in a terminal: `venv\Scripts\python -m sensing.watcher`
3. Register the agent in JetBrains Air: copy the entry from `config/acp.json.example` into Air's `acp.json`
   (in Air: agent picker → Manage Agents → Edit acp.json; macOS: `~/Library/Application Support/JetBrains/Air/acp.json`)
   and fix the paths. Keep `"AGENT_BRAIN": "real"` in its `env` block (`real` is the default; `mock` replays a recorded demo and is used only if set explicitly).
   Air then starts `python run_agent.py` over stdio.
4. In Air's agent chat type `/watch`. The agent now streams alerts and asks for approval before any revert.

## Demo scenario

The scenario changes files in `demo/protected/` only (local text files, no real malware, no network):

```powershell
python -m knowledge.scenario.run_demo --list          # show the 8 steps
python -m knowledge.scenario.run_demo --step 3        # one step (M1 trigger: extra SSH key)
python -m knowledge.scenario.run_demo --all --delay 8 # whole attack, 8 s between steps
python -m knowledge.scenario.run_demo --reset         # restore files + empty notes (stop the watcher first)
```

| Step | Who | Change | Expected verdict |
|---|---|---|---|
| 1 | Marek | `app/config.yaml` port 80 → 8080, **with note** | SAFE |
| 2 | Ania | adds `ania@backup` SSH key, **with note** | SAFE |
| 3 | Attacker | appends `root@kali` SSH key | DANGEROUS (T1098.004) |
| 4 | Attacker | cron job `curl … \| sh` every 30 min | DANGEROUS (T1053.003) |
| 5 | Attacker | `logging: enabled` → `false` | DANGEROUS (T1685, formerly T1562.001) |
| 6 | Attacker | bank account in invoice template replaced | REVIEW / DANGEROUS (T1565.001) |
| 7 | Attacker | encrypts `docs/procedures.txt`, drops ransom note | DANGEROUS (T1486) |
| 8 | Marek | adds a host entry, **no note** | REVIEW |

## Change notes

The team announces changes in `demo/change_notes.md`, one per line (local time):

```
2026-12-05 15:02 | Marek | app/config.yaml | changed web port to 8080 because of firewall issue
```

The target can be an exact path, a glob (`ssh/*`) or a folder (`cron/`). Lines starting with `#` are ignored.

## Extending the knowledge base

Drop a new runbook into `knowledge/data/runbooks/` with this structure, then rebuild the index
with `python -m knowledge.build_index` (works offline):

```
# <Title>
technique_id: T1234.001
## 1. Indicators
## 2. Response
## 3. Verification
```

## More documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): components, data flow, design decisions
- [DATASETS.md](DATASETS.md): datasets used (MITRE ATT&CK, own runbooks, synthetic demo data)
- [MCP.md](MCP.md): using our knowledge base from any ACP agent through MCP
- [PITCH.md](PITCH.md): 5-minute pitch, demo script, jury Q&A
- [contracts/CONTRACTS.md](../contracts/CONTRACTS.md): interfaces between the team's components
