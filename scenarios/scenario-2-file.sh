#!/usr/bin/env bash
# Scenario 2: a malicious file is dropped on the victim, with cron persistence.
# ATT&CK: T1105 Ingress Tool Transfer (C2), T1053.003 Scheduled Task/Job: Cron (Persistence).
# Run by lab.sh inside the VM. The file is the EICAR antivirus test file (harmless,
# but every engine flags it), so VirusTotal and OTX return a real malicious verdict.
#
# Chain under test: Wazuh FIM detects (rules 100102 then 100103) -> n8n WF2 ->
# enrich the hash with VirusTotal and OTX -> TheHive case -> analyst approval ->
# quarantine the file and remove its cron persistence on the victim.
set -euo pipefail

DROP=/srv/downloads/system-update.sh
CRON=/etc/cron.d/system-update
# EICAR standard antivirus test string, base64 so the shell never sees its metacharacters
EICAR_B64='WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo='
export EVDIR=evidence/scenario-2
mkdir -p "$EVDIR"

say "Scenario 2 - Malicious file download and cron persistence"
echo "Target: victim-web01   File: $DROP   Persistence: $CRON"

say "Step 1 - Ingress tool transfer: drop the malicious file (T1105)"
compose exec -T victim sh -c "echo '$EICAR_B64' | base64 -d > $DROP && chmod +x $DROP && echo dropped $DROP"

say "Step 2 - Wait for Wazuh FIM rule 100102 (suspicious file)"
wait_alert 100102 120 || die "Rule 100102 did not fire. FIM realtime may need a few seconds; try again."

say "Step 3 - Persistence: plant a cron job that runs the file (T1053.003)"
compose exec -T victim sh -c "printf '* * * * * root %s\\n' $DROP > $CRON && echo planted $CRON"

say "Step 4 - Wait for Wazuh FIM rule 100103 (cron persistence)"
wait_alert 100103 120 || die "Rule 100103 did not fire."

echo ""
echo "The attack is done and detected. Now, as the analyst:"
echo "  1. Open n8n at http://localhost:5678 -> Executions -> the running WF2"
echo "  2. Open the decision form (link is in the 'Create approval task' node, or the TheHive case task)"
echo "  3. Approve the quarantine"
echo ""
echo "Then run:  ./lab.sh scenario 2 --verify"
