# sensing/ (P2): watcher, backups, SQLite, revert

Always-on process that notices every change in `demo/protected/`, keeps clean
backups, writes change events (CONTRACTS §3) to `data/app.db`, and does the
approved revert / restore / accept. No LLM here.

## Run

```bash
python -m venv .venv && .venv/bin/pip install -r sensing/requirements.txt   # Windows: .venv\Scripts\pip
python -m sensing.dev_poke seed          # sample files in demo/protected (skip once P4's files exist)
python -m sensing.watcher                # Ctrl+C to stop; --poll if watchdog misbehaves
python -m sensing.dev_poke add-key       # in another terminal: triggers a change
python -m sensing.dev_poke status
python -m pytest sensing/tests -q
python -m sensing.export_audit          # incident report -> data/reports/audit_<ts>.md
```

`python -m sensing.watcher --rebaseline` takes the current files as known-good
again (use it after P4 changes the demo files). `python -m sensing.make_fixtures`
regenerates `contracts/fixtures/change_*.json` from the real diff code.

`python -m sensing.export_audit [--since-minutes N] [--change chg_12] [--out -]` writes
the demo's "show the audit log" step: summary, then per change the diff, verdict with
sources, operator answers and what was done, then the full timeline. Permission rows
logged by both P1 and P3 within 10 s are shown once.

## For the other parts

| You need | Import |
|---|---|
| Config | `from contracts.config import load_config` (path values are absolute `Path`s) |
| LLM tools | `from sensing.tools import TOOLS` (list_pending_changes, get_change, get_file_history, get_status) |
| Actions after approval | `from sensing import actions` → `preview`, `revert_hunks`, `restore_file`, `accept_change` |
| DB helpers | `from sensing import db` → `save_verdict`, `get_verdicts`, `set_change_status`, `audit`, `get_change`, `list_changes` |

- Tools and actions never raise: failures come back as `{"error": ...}` / `{"ok": false, "error": ...}`.
- `preview()` also returns `abs_path` (ACP diff content needs an absolute path).
- `save_verdict()` also moves the change from pending/processing to `judged`.
- Our own writes update the baseline before touching the file, so the watcher never re-alerts on them.

## Behaviour beyond CONTRACTS

- **Hunks:** every contiguous edit is its own hunk. One unchanged line between two
  edits is enough to revert them separately (the "≥ 3 lines" rule in §6 is no longer needed).
- **Long lines** (> 240 chars, e.g. RSA keys) are shown as `head…tail` in hunk text.
- **Small encrypted files:** the §3 rule `entropy_after >= 7.5` misses files under
  ~450 bytes (300 random bytes average 7.29). `looks_encrypted` is also true when the
  new content is binary and its entropy is within 0.5 bits of what random bytes of that
  size would score. Text (including base64) never matches this second rule.
- **Re-edits:** if a file changes again while its change is still `pending`, that change
  is updated in place (same `change_id`, new hunks and `detected_at`). Once the brain
  has picked it up, a new change is created.
- **Queue order:** `list_pending_changes` hands out changes that look encrypted first
  (no model needed, so their restore is offered at once), then the rest oldest first.
  For the full effect the brain should take one change at a time (`limit=1`) in watch
  mode, so an encryption that happens mid-batch does not wait behind slow verdicts.
- **Edit then undo:** if a file goes back to its baseline while its change is still
  `pending`, that change is set to `reverted`.
- **is_binary** is true if either the old or the new content is binary.
- **Detection latency:** a path is processed once it is quiet for 1 s, at most
  `batch_window_seconds` after its first event (about 1.3 s in practice).
- **Restart:** the baseline is kept; anything changed while the watcher was off is reported.
- **Undo a created file** (revert all its hunks, or `restore_file`) deletes it.
- `backup_created` also uses `reason: "initial"` for the first snapshot.
- **Reverts** refuse to act if the file changed again since detection. **Restore** always
  puts the known-good file back, after checking the backup's hash.
- **Accept after a later attack:** the watcher keeps a copy of every content it reports
  (`data/backups/snapshots/<sha256>`). If the file changed again after detection,
  `accept_change` makes the *detected* content (the one the operator saw) the new
  baseline and leaves the file alone; the newer edit stays reported as its own change.
  `preview(..., {"type": "accept"})` shows known-good now → known-good after.
- **Baseline moved under a newer change** (an older change was accepted after it was
  detected): if nobody has picked the newer change up yet, it is re-diffed against the new
  baseline (same `change_id`), so only the new lines are left to judge. If it was already
  picked up, its hunk ids stay valid: `revert_hunks` undoes the chosen lines on top of the
  new baseline, and `restore_file` puts back the newest known-good version, so neither
  takes back the accepted edit.
