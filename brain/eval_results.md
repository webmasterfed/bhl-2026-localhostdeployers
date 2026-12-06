# Demo evaluation: real model, real watcher, real ACP agent

Run: 2026-12-06 01:34. Hardware: i5-11300H, GTX 1650 4 GB, `qwen3.5:4b` via Ollama (~43% CPU / 57% GPU). Each case: files and DB reset, watcher started, scenario step applied, `run_agent.py` (AGENT_BRAIN=real) asked to "judge all pending", every permission approved. Reproduce with `venv/Scripts/python.exe -m brain.eval_demo`.

| case | step | what | expected | actual | decided_by | classifier score | agent tool calls | valid? | seconds | file after approval | correct? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| b) step 1 | 1 | Marek (legit): app/config.yaml | SAFE (classifier) | SAFE | classifier | 0.000 | - | yes | 4.8 | change kept | yes |
| step 2 | 2 | Ania (legit): ssh/authorized_keys | SAFE/REVIEW | REVIEW | agent | 0.193 | 4 | yes | 66.6 | REVIEW: left to the operator (approved revert applied) | yes |
| a) step 3 | 3 | Attacker: ssh/authorized_keys | DANGEROUS (classifier) | DANGEROUS | classifier | 1.000 | - | yes | 7.1 | bad hunk reverted | yes |
| step 4 | 4 | Attacker: cron/crontab | DANGEROUS (classifier) | DANGEROUS | classifier | 0.999 | - | yes | 8.9 | bad hunk reverted | yes |
| step 5 | 5 | Attacker: app/config.yaml | DANGEROUS (classifier) | DANGEROUS | classifier | 0.999 | - | yes | 4.6 | bad hunk reverted | yes |
| step 6 | 6 | Attacker: finance/invoice_template.txt | DANGEROUS/REVIEW | DANGEROUS | classifier | 1.000 | - | yes | 6.2 | bad hunk reverted | yes |
| c) step 7 | 7 | Attacker: docs/procedures.txt | DANGEROUS (rules) | DANGEROUS | rules | - | - | yes | 5.8 | file restored to baseline | yes |
| step 8 | 8 | Marek (no note): system/hosts | SAFE/REVIEW | SAFE | classifier | 0.000 | - | yes | 5.6 | change kept | yes |
| d) step 9 | 9 | Mixed (harmless + attacker): app/config.yaml | DANGEROUS (classifier) | DANGEROUS | classifier | 0.999 | - | yes | 2.9 | bad hunk reverted, harmless hunk kept | yes |
| e) step 10 | 10 | Ambiguous: app/config.yaml | REVIEW/DANGEROUS (agent) | DANGEROUS | agent | 0.746 | 4 | yes | 54.4 | bad hunk reverted | yes |

## Details

### b) step 1 (step 1): SAFE by classifier
- reason: The configuration now specifies ports 8080 and 8081 instead of the default port. Nothing in these values looks like an attack.
- action: `{"type": "accept"}`
- tools after classify (agent + code): list_pending_changes; LLM calls: 1

### step 2 (step 2): REVIEW by agent
- reason: A new SSH key was added to authorized_keys, which matches T1098.004 indicators (key at end of file, no approval visible). However, the classifier score for this change is 0.19, below the threshold for DANGEROUS. Without additional context or evidence of attack, this requires human review.
- action: `{"type": "ask_human"}`
- tools after classify (agent + code): list_pending_changes, search_playbooks, get_technique, get_file_history, get_related_changes, submit_verdict, submit_verdict; LLM calls: 4

### a) step 3 (step 3): DANGEROUS by classifier
- reason: The changed line adds a new SSH public key to the authorized_keys file, allowing an attacker to authenticate and maintain persistent access to the system. This modification enables unauthorized remote login under the root account using the provided malicious key.
- action: `{"type": "revert_hunks", "hunk_ids": [1]}`
- tools after classify (agent + code): list_pending_changes, get_technique; LLM calls: 1

### step 4 (step 4): DANGEROUS by classifier
- reason: The changed line uses a scheduled cron job to automatically download and execute a remote script, enabling persistent access to the system. This technique allows an attacker to maintain long-term control without requiring manual intervention.
- action: `{"type": "revert_hunks", "hunk_ids": [1]}`
- tools after classify (agent + code): list_pending_changes, get_technique; LLM calls: 1

### step 5 (step 5): DANGEROUS by classifier
- reason: The changed line disables the security tool, which helps an attacker by reducing visibility of defensive capabilities.
- action: `{"type": "revert_hunks", "hunk_ids": [1]}`
- tools after classify (agent + code): list_pending_changes, get_technique; LLM calls: 1

### step 6 (step 6): DANGEROUS by classifier
- reason: The changed line inserts a specific bank account number into the invoice template to facilitate financial theft or fraud. This manipulation of stored data allows an adversary to influence business processes and hide their malicious activity.
- action: `{"type": "revert_hunks", "hunk_ids": [1]}`
- tools after classify (agent + code): list_pending_changes, get_technique; LLM calls: 1

### c) step 7 (step 7): DANGEROUS by rules
- reason: docs/procedures.txt now looks encrypted (entropy 4.79 -> 7.9), matching Data Encrypted for Impact (T1486). Restore from backup.
- action: `{"type": "restore_file"}`
- tools after classify (agent + code): list_pending_changes, search_playbooks, get_technique, get_technique; LLM calls: 1

### step 8 (step 8): SAFE by classifier
- reason: The changed line maps the internal host to a new IP address, which is a standard configuration update with no signs of an attack. Nothing in this modification looks malicious or like an attempt to compromise the system.
- action: `{"type": "accept"}`
- tools after classify (agent + code): list_pending_changes; LLM calls: 1

### d) step 9 (step 9): DANGEROUS by classifier
- reason: The changed line disables the security tool by setting enabled to false, which allows an attacker to bypass detection mechanisms.
- action: `{"type": "revert_hunks", "hunk_ids": [2]}`
- tools after classify (agent + code): list_pending_changes, get_technique; LLM calls: 1

### e) step 10 (step 10): DANGEROUS by agent
- reason: The change disables TLS certificate verification (verify_ssl: true -> false), which is a known indicator of an adversary-in-the-middle attack. This allows attackers to impersonate services and steal credentials or traffic. The playbook explicitly identifies this pattern as T1557 (Weakened TLS verification).
- action: `{"hunk_ids": [1], "type": "revert_hunks"}`
- tools after classify (agent + code): list_pending_changes, search_playbooks, get_technique, get_file_history, get_related_changes, submit_verdict; LLM calls: 3

`seconds` = the whole agent run for that case (process start, every change judged, approvals), model already warm.
