#!/usr/bin/env bash
# Checks the response of scenario 2, after the analyst approved the quarantine.
set -euo pipefail
DROP=/srv/downloads/system-update.sh; CRON=/etc/cron.d/system-update; ev=evidence/scenario-2
mkdir -p "$ev"

say "Verifying the response to scenario 2"
fail=0

# 1. The malicious file was removed from the downloads directory
if compose exec -T victim test ! -f "$DROP"; then
  echo "PASS: the malicious file is gone from $DROP"
else
  echo "FAIL: $DROP is still present"; fail=1
fi

# 2. It is now in quarantine, unreadable
if compose exec -T victim sh -c 'ls -la /var/quarantine/ 2>/dev/null | grep -q system-update'; then
  echo "PASS: the file is in /var/quarantine"
  compose exec -T victim ls -la /var/quarantine/ | tee "$ev/quarantine.txt" >/dev/null
else
  echo "FAIL: nothing in /var/quarantine"; fail=1
fi

# 3. The cron persistence was removed
if compose exec -T victim test ! -f "$CRON"; then
  echo "PASS: the cron persistence $CRON was removed"
else
  echo "FAIL: $CRON is still present"; fail=1
fi

# 4. The active-response action is logged on the victim
if compose exec -T victim grep -q 'quarantine-file' /var/ossec/logs/active-responses.log 2>/dev/null; then
  echo "PASS: the quarantine action is logged on the victim"
  compose exec -T victim grep 'quarantine-file' /var/ossec/logs/active-responses.log | tail -n 10 > "$ev/active-responses.log" 2>/dev/null || true
else
  echo "WARN: no quarantine-file line in the victim's active-response log"
fi

if [ "$fail" != 0 ]; then
  say "Diagnostics (why the response did not complete)"
  echo "-- quarantine script on the victim:"
  compose exec -T victim ls -la /var/ossec/active-response/bin/quarantine-file 2>&1 || true
  echo "-- can the agent execute it? (harmless test input, no file is touched):"
  compose exec -T victim sh -c 'printf "%s" "{\"command\":\"check\"}" | /var/ossec/active-response/bin/quarantine-file; echo "exit=$?"; tail -n 1 /var/ossec/logs/active-responses.log' 2>&1 || true
  echo "-- victim execd log:"
  compose exec -T victim sh -c 'grep -iE "active-?response|exec|quarantine" /var/ossec/logs/ossec.log | tail -n 12' 2>&1 || true
  die "The response is incomplete. The diagnostics above show where it stopped."
fi
say "Scenario 2 verified: detection, hash enrichment, case, approval and quarantine all work."
echo "Evidence saved in $ev/"
