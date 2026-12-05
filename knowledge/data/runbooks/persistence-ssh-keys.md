# Account Manipulation: SSH Authorized Keys
technique_id: T1098.004

An attacker who adds their own public key to an authorized_keys file can log in
again at any time without a password, even after passwords are changed.
MITRE ATT&CK: T1098.004 (Account Manipulation: SSH Authorized Keys), tactic Persistence.

## 1. Indicators
- A new line in authorized_keys that no team member announced in the change notes.
- Comments such as root@kali, root@localhost or a random hostname are typical for attacker tooling.
- A key appended at the very end of the file, outside the managed sections, is suspicious.
- An RSA key appearing in a file where the team only uses ed25519 keys.
- Several keys added at once while the change notes mention only one of them.
- The change happens together with other unexplained changes (new cron job, disabled logging).

## 2. Response
Do not delete the whole file: remove only the unexplained key lines and keep keys that are
covered by a change note. Rotate credentials of the affected account, check the same key on
other hosts, and look for other persistence (cron jobs, new users) added around the same time.
- Revert only the hunk that contains the unknown key; accept hunks that match a change note.
- If the file was replaced completely, restore it from the last clean backup.
- Ask the author of any matching change note to confirm the key fingerprint.
- Record the removed key (full line) in the incident log as evidence.
- Related: persistence via cron (T1053.003), see persistence-cron.md.

## 3. Verification
- authorized_keys contains only keys that are in the managed list or in a change note.
- The file hash equals the new accepted baseline; no new change is pending for this file.
- The removed key does not reappear after a few minutes (re-check the watcher status).
- File permissions are restrictive (owner read/write only) on the real host.
