# Disable or Modify Tools (logging turned off)
technique_id: T1685

Turning off logging is a common first step of an attack: without logs the team cannot see
what happened next. A single changed value (enabled: true -> false) is enough.
MITRE ATT&CK: T1685 (Disable or Modify Tools), tactic Defense Evasion. In ATT&CK
versions before v20 the same technique was T1562.001 (Impair Defenses: Disable or Modify
Tools); T1562 and T1562.001 are now revoked and replaced by T1685.

## 1. Indicators
- A logging, audit or monitoring setting changed from enabled/true to disabled/false.
- The log level lowered (info -> error/none) or the log path pointed to /dev/null.
- Log retention shortened sharply without a change note.
- The change appears close in time to other unexplained changes in the same host.
- No change note mentions logging, audit or monitoring for this file.

## 2. Response
- Treat any unexplained change that reduces visibility as DANGEROUS until a person confirms it.
- Revert only the hunk that disables logging; keep other config changes that match a note
  (for example an announced port change in the same file).
- After the revert, check what happened while logging was off: look at other changed files
  from the same time window.
- Ask the operator to confirm whether anyone planned maintenance on logging.

## 3. Verification
- The setting is back to enabled: true and the log level is the agreed value (info).
- The application writes new lines to its log file after the change.
- The config file has no other pending, unexplained hunks.
- The incident log records who approved the revert and when.
