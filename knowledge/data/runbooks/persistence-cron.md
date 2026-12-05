# Scheduled Task/Job: Cron
technique_id: T1053.003

Attackers add cron jobs so that their code runs again and again, for example a job that
downloads a script from the internet and pipes it to a shell every few minutes.
MITRE ATT&CK: T1053.003 (Scheduled Task/Job: Cron), tactics Execution, Persistence,
Privilege Escalation.

## 1. Indicators
- A new crontab line that is not announced in the change notes.
- The command downloads and runs code in one step: curl ... | sh, wget -O- ... | bash.
- The command contacts a raw IP address instead of an internal host name.
- Very frequent schedules such as */1, */5 or */30 minutes for a job nobody owns.
- Output is hidden (> /dev/null 2>&1) or the job runs from /tmp or a hidden folder.
- Legitimate jobs in this environment: nightly backup at 02:00 and logrotate at 03:15.

## 2. Response
- Remove the unexplained cron line by reverting only its hunk; keep the backup and
  logrotate jobs unchanged.
- Note the remote address (for example 203.0.113.7) in the incident log and block it on
  the firewall when the network is available again.
- Look for files the job may already have downloaded (scripts in /tmp, new binaries).
- Check other persistence places at the same time: authorized_keys, new users, startup scripts.
- If the whole crontab was rewritten, restore it from the last clean backup.

## 3. Verification
- The crontab contains only the jobs listed in the managed file and in change notes.
- No pending change remains for the crontab after the revert.
- No new outgoing connections to the remote address are seen after the fix.
- The nightly backup job still runs at the next scheduled time.
