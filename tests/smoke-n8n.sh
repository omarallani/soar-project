#!/usr/bin/env bash
# Sourced by "./lab.sh smoke n8n". Uses a made-up alert (203.0.113.0/24 is reserved
# for documentation) to check n8n -> TheHive. Nothing is run on the victim.
ref="smoke-$(date +%s)"
hook="$N8N_URL/webhook/wazuh-ssh"

code=$(BODY='{}' api POST "$hook")
[ "$code" = 403 ] || die "The webhook accepted a request without the token (HTTP $code)."
echo "PASS: the webhook refuses requests without the token"

compose exec -T wazuh.manager test -x /var/ossec/integrations/custom-n8n || die "The Wazuh integration is not installed."
compose exec -T wazuh.manager /var/ossec/bin/wazuh-analysisd -t || die "The custom Wazuh rules are not valid."
echo "PASS: Wazuh accepts the custom rules and the integration is installed"

alert=$(jq -n --arg id "$ref" '{id: $id, timestamp: (now | todate), rule: {id: "100100", level: 10, description: "Smoke test alert", mitre: {id: ["T1110.001"]}},
  agent: {id: "001", name: "victim-web01"}, data: {srcip: "203.0.113.10", dstuser: "smoketest"}, full_log: "synthetic alert sent by lab.sh smoke n8n"}')
expect "synthetic alert sent to n8n" "$(BODY=$alert api POST "$hook" -H "X-Lab-Token: $N8N_WEBHOOK_TOKEN")"

query=$(jq -n --arg r "$ref" '{query: [{_name: "listAlert"}, {_name: "filter", _field: "sourceRef", _value: $r}]}')
found=0
for _ in $(seq 15); do
  sleep 2
  code=$(BODY=$query api POST "$TH_URL/api/v1/query" -H "Authorization: Bearer $THEHIVE_API_KEY")
  if [ "$code" = 200 ]; then found=$(jq length "$RESP"); fi
  [ "$found" = 0 ] || break
done
[ "$found" = 1 ] || die "The alert did not reach TheHive (HTTP $code). Open n8n > Executions to see the failed step."
echo "PASS: workflow 1 recorded the alert in TheHive (reference $ref)"
