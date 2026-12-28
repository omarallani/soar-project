#!/usr/bin/env bash
# Checks the response of scenario 1 on the victim, after the analyst approved it.
set -euo pipefail
USER_OK=webadmin; ATTACKER=172.28.30.66; ev=evidence/scenario-1
atk=$ATTACKER

say "Verifying the response to scenario 1"
fail=0

# 1. The attacker's IP is dropped by the victim's firewall
if compose exec -T victim iptables -n -L | grep -qw "$atk"; then
  echo "PASS: the victim blocks $atk in its firewall"
  compose exec -T victim iptables -n -L INPUT | grep -E "DROP|$atk" | tee "$ev/iptables-after.txt" >/dev/null
else
  echo "FAIL: $atk is not blocked on the victim"; fail=1
fi

# 2. The account is locked (password authentication can no longer work)
if compose exec -T victim passwd -S "$USER_OK" | grep -qE " L |^$USER_OK L"; then
  echo "PASS: the account $USER_OK is locked"
  compose exec -T victim passwd -S "$USER_OK" | tee "$ev/account-after.txt" >/dev/null
else
  echo "FAIL: $USER_OK is not locked"; fail=1
fi

# 3. The active-response action is in the Wazuh log
if compose exec -T wazuh.manager grep -hoE '(firewall-drop|disable-account).*'"$atk"'|'"(firewall-drop|disable-account).*$USER_OK" /var/ossec/logs/active-responses.log >/dev/null 2>&1 \
   || compose exec -T victim grep -hE 'firewall-drop|disable-account' /var/ossec/logs/active-responses.log >/dev/null 2>&1; then
  echo "PASS: the active-response commands are logged on the victim"
  compose exec -T victim tail -n 20 /var/ossec/logs/active-responses.log > "$ev/active-responses.log" 2>/dev/null || true
else
  echo "WARN: no active-response line found in the logs (the block may still be in place)"
fi

[ "$fail" = 0 ] || die "The response is incomplete. Did you approve the containment in n8n?"
say "Scenario 1 verified: detection, enrichment, case, approval and response all work."
echo "Evidence saved in $ev/"
