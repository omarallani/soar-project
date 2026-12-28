#!/usr/bin/env bash
# Sourced by "./lab.sh smoke". One failed SSH login from the attacker must become
# a Wazuh alert, both on the manager and in the indexer.

user="smoketest$RANDOM"
echo "Attacker tries to log in as the unknown user $user"
compose exec -T attacker sshpass -p wrong ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -o ConnectTimeout=5 "$user@172.28.30.10" true || true

manager_alert() { compose exec -T wazuh.manager grep -F "$user" /var/ossec/logs/alerts/alerts.json | head -1; }
indexer_hits() {
  curl -fsk -u "admin:$WAZUH_INDEXER_PASSWORD" -H 'Content-Type: application/json' \
    'https://127.0.0.1:9200/wazuh-alerts-*/_count' \
    -d "{\"query\":{\"match_phrase\":{\"full_log\":\"$user\"}}}" | jq -r .count
}

alert=
for _ in $(seq 20); do alert=$(manager_alert || true); [ -n "$alert" ] && break; sleep 3; done
[ -n "$alert" ] || { echo "FAIL: no alert on the manager after 60s"; exit 1; }
echo "PASS: alert on the manager"
jq '{timestamp, rule: {id: .rule.id, level: .rule.level, description: .rule.description, mitre: .rule.mitre}, agent, data, full_log}' <<<"$alert"

hits=0
for _ in $(seq 20); do hits=$(indexer_hits || echo 0); [ "${hits:-0}" -gt 0 ] && break; sleep 3; done
[ "${hits:-0}" -gt 0 ] || { echo "FAIL: the alert did not reach the indexer after 60s"; exit 1; }
echo "PASS: $hits matching alert(s) in the indexer"

if compose exec -T victim curl -sS -m 5 -o /dev/null https://example.com 2>/dev/null; then
  echo "FAIL: the victim can reach the Internet"; exit 1
fi
echo "PASS: the victim has no Internet access"
