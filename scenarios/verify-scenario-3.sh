#!/usr/bin/env bash
# Checks the response to scenario 3 after the analyst approved it.
set -euo pipefail
SHELL_FILE=/var/www/html/upload.php; ev=evidence/scenario-3
mkdir -p "$ev"; rm -f "$ev/final-case.json"
say "Verifying the response to scenario 3"
fail=0

if compose exec -T victim test ! -f "$SHELL_FILE"; then
  echo "PASS: the web shell is gone from $SHELL_FILE"
else
  echo "FAIL: $SHELL_FILE is still present"; fail=1
fi
if compose exec -T victim sh -c 'ls /var/quarantine/ 2>/dev/null | grep -q upload.php'; then
  echo "PASS: the web shell is in /var/quarantine"
  compose exec -T victim ls -la /var/quarantine/ | tee "$ev/quarantine.txt" >/dev/null
else
  echo "FAIL: nothing matching upload.php in /var/quarantine"; fail=1
fi
if compose exec -T victim grep -q 'quarantine-file.*upload.php\|quarantined.*upload.php' /var/ossec/logs/active-responses.log 2>/dev/null; then
  echo "PASS: the quarantine action is logged on the victim"
  compose exec -T victim grep 'quarantine-file' /var/ossec/logs/active-responses.log | tail -n 10 > "$ev/active-responses.log" 2>/dev/null || true
else
  echo "WARN: no quarantine line for upload.php in the victim log"
fi
# The final state of the case that this run created
id=$(jq -r '._id // empty' "$ev/ai-case.json" 2>/dev/null || true)
if [ -n "$id" ] && [ "$(api GET "$TH_URL/api/v1/case/$id" -H "Authorization: Bearer $THEHIVE_API_KEY")" = 200 ]; then
  jq . "$RESP" > "$ev/final-case.json"
fi
case_ok() { jq -e --arg t "$1" '.description | contains($t)' "$ev/ai-case.json" >/dev/null 2>&1; }
if case_ok "**Host:** victim-web01" && case_ok "/etc/passwd"; then
  echo "PASS: the AI-triage case contains the real alert and the decoded command"
else
  echo "FAIL: no AI-triage case with the real alert (run './lab.sh scenario 3' first)"; fail=1
fi
if case_ok "**Malicious:** True"; then
  echo "PASS: the AI assessed the command as malicious"
else
  echo "FAIL: the AI did not assess the command as malicious"; fail=1
fi
if jq -e '.status == "TruePositive"' "$ev/final-case.json" >/dev/null 2>&1; then
  echo "PASS: approved in TheHive, and the workflow closed the case as a true positive"
else
  echo "FAIL: the case is not closed as a true positive"; fail=1
fi
[ "$fail" = 0 ] || die "The response is incomplete. Was the approval task completed in TheHive?"
say "Scenario 3 verified: detection, AI triage, case, human approval and quarantine all work."
echo "Evidence saved in $ev/"
