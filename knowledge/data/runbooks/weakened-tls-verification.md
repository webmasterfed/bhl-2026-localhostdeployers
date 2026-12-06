# Weakened TLS verification (certificate checks turned off)
technique_id: T1557

Applications that call other services over HTTPS normally verify the server certificate.
Setting a verification option to false (verify_ssl: false, insecure: true, tls_skip_verify)
lets anyone on the network path pretend to be that service, read the traffic and steal the
credentials or tokens it carries. Teams do turn it off "temporarily" to get around a
certificate problem, so the same change can be a shortcut or a first step of an attack.
MITRE ATT&CK: T1557 (Adversary-in-the-Middle), tactic Credential Access / Collection; it
often goes together with T1556 (Modify Authentication Process).

## 1. Indicators
- A setting such as verify_ssl, ssl_verify, insecure_skip_verify or tls_verify changed from true to false.
- The same file also points a webhook, callback or API URL at a host nobody recognises.
- Other security settings (logging, authentication, firewall) changed in the same time window.
- The change was made outside a maintenance window or by someone who does not own the service.

## 2. Response
- Do not accept the change until a person confirms why verification was disabled.
- If nobody can explain it, revert only the hunk that disables verification and keep other hunks.
- Check the neighbouring settings in the same file (webhook and callback URLs, credentials).
- Look at other files changed near the same time (get_related_changes) before deciding.
- If the certificate problem is real, fix the certificate or trust store instead of turning checks off.

## 3. Verification
- The verification setting is true again and the service still connects.
- No webhook or callback URL points to an unknown external host.
- The incident log records who approved the revert and when.
