#!/usr/bin/env bash
# Scenario 1: SSH password guessing followed by a successful login.
# ATT&CK: T1110.001 Password Guessing (Credential Access), T1078 Valid Accounts (Initial Access).
# Run by lab.sh inside the VM. The attacker container drives it; nothing is run on this laptop.
#
# Chain under test: Wazuh detects (rules 100100 then 100101) -> forwards to n8n ->
# n8n enriches with OTX and VirusTotal -> opens a TheHive case -> waits for the
# analyst -> on approval, blocks the IP and locks the account on the victim.
set -euo pipefail

VICTIM=172.28.30.10            # the victim, on the attack network
ATTACKER=172.28.30.66         # the attacker, fixed in lab/compose.yml
USER_OK=webadmin              # a real account on the victim
PASS_OK=sunshine             # its weak password (set in lab/victim/Dockerfile)
WRONG=(hunter2 123456 password letmein qwerty admin root toor welcome)   # the guesses

ev=evidence/scenario-1
ssh_as() { compose exec -T attacker sshpass -p "$2" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o LogLevel=ERROR -o ConnectTimeout=5 "$1@$VICTIM" "${3:-true}"; }

mkdir -p "$ev"
say "Scenario 1 - SSH password guessing then account compromise"
echo "Attacker: $ATTACKER   Victim: $VICTIM   Target account: $USER_OK"

say "Step 1 - Guessing: wrong passwords for $USER_OK"
for p in "${WRONG[@]}"; do
  ssh_as "$USER_OK" "$p" >/dev/null 2>&1 || true
  echo "  tried $USER_OK:$p"
  sleep 1
done

say "Step 2 - Wait for Wazuh rule 100100 (guessing)"
wait_alert 100100 90 || die "Rule 100100 did not fire. Check 'compose logs n8n'."

say "Step 3 - The guessing succeeds: correct password"
sleep 3
ssh_as "$USER_OK" "$PASS_OK" "id; hostname" || die "The login that should succeed failed. Check the victim."

say "Step 4 - Wait for Wazuh rule 100101 (compromise) and the n8n case"
wait_alert 100101 90 || die "Rule 100101 did not fire."

echo ""
echo "The attack is done and detected. Now, as the analyst:"
echo "  1. Open n8n at http://localhost:5678 (or TheHive at http://localhost:9000/thehive)"
echo "  2. Find the case for '$USER_OK ... SSH password guessing'"
echo "  3. Open the decision form linked in the 'Approve or reject' task"
echo "  4. Approve the containment"
echo ""
echo "Then run:  ./lab.sh scenario 1 --verify   (checks the IP block and the locked account)"
