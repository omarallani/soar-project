# MITRE ATT&CK mapping

Tactic names follow ATT&CK v19 (April 2026), which split the former Defense Evasion tactic into Stealth and Defense Impairment. A technique can belong to several tactics. The table gives the one that applies to the scenario.

| Scenario | Technique | Tactic | What happens in the lab | Detection | Response |
|---|---|---|---|---|---|
| 1 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Credential Access | Nine wrong passwords for one SSH account | Rule 100100: five failures in two minutes from one address | Block the source IP |
| 1 | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Initial Access | Login with the guessed password | Rule 100101: a login that follows 100100 from the same address | Lock the account |
| 2 | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer | Command and Control | A malicious file appears in `/srv/downloads` | Rule 100102: file integrity monitoring | Quarantine the file |
| 2 | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Cron | Persistence | A cron job runs that file every minute | Rule 100103: file integrity monitoring | Remove the cron job |
| 3 | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell | Persistence | `upload.php` appears in the web root | Rule 100104: file integrity monitoring | Quarantine the file |
| 3 | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Unix Shell | Execution | The web shell receives shell commands | Rule 100106: web request log | Quarantine the file |
| 3 | [T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information | Stealth | The command is hidden in base64 | Rule 100106, then decoding in WF3 | Quarantine the file |

The rules carry these identifiers, so they appear in every Wazuh alert and as tags in TheHive: [soar_rules.xml](../stacks/wazuh/config/rules/soar_rules.xml).
