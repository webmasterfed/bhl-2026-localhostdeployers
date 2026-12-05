# Data Manipulation: Stored Data Manipulation
technique_id: T1565.001

Attackers change stored data to cause harm or steal money, for example by replacing the
bank account number in an invoice template so that customers pay the attacker.
MITRE ATT&CK: T1565.001 (Data Manipulation: Stored Data Manipulation), tactic Impact.
Related: business payment fraud uses the same idea.

## 1. Indicators
- Bank account, IBAN, SWIFT or payee name changed in an invoice or payment template.
- No change note from finance announces the new account.
- The new account is in a different bank or country than the old one.
- Only the payment details change while the rest of the document stays the same.
- The procedure says bank details may change only with written approval of two people;
  a single unexplained edit breaks that rule.

## 2. Response
- Do not accept the change automatically. Mark it UNEXPLAINED at least, THEIRS if other
  attack signs exist on the same host.
- Restore the previous account number from the last clean backup (revert the hunk).
- Contact finance through a known channel (phone list, in person), never through contact
  data found in the changed file.
- Check whether invoices were already generated from the changed template and warn the
  customers who received them.

## 3. Verification
- The template shows the account number that finance confirmed.
- Finance has written down the confirmation in the change notes or incident log.
- No other templates or payment files changed in the same time window.
