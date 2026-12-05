# Data Encrypted for Impact
technique_id: T1486

Ransomware encrypts files so that the owner cannot read them and then leaves a note that
asks for payment. Encrypted files look like random bytes.
MITRE ATT&CK: T1486 (Data Encrypted for Impact), tactic Impact.

## 1. Indicators
- A text file suddenly becomes binary with very high entropy (close to 8 bits per byte).
- A new file appears with a name like README_DECRYPT.txt, HOW_TO_RECOVER.txt or similar.
- The note asks for contact or payment to get a decryption key.
- Many files change within a short time, often documents first.
- No change note can explain why a readable document turned into random data.

## 2. Response
- Treat it as DANGEROUS with high confidence. Do not pay and do not contact the address in the note.
- Keep the host isolated from the network; keep the local agent running.
- Restore each encrypted file completely from the last clean backup (restore_file, not a hunk
  revert: an encrypted file has no readable lines to revert).
- Keep a copy of the ransom note in the incident log as evidence, then remove it from the
  protected folder.
- Check how the attacker got in: look for new SSH keys, cron jobs and disabled logging.

## 3. Verification
- Restored files are readable text again and their hash equals the clean backup.
- Entropy of restored files is back to normal for text (about 4-5 bits per byte).
- No new high-entropy changes appear in the next minutes.
- Backups themselves were not encrypted (check the backup folder).
