#!/usr/bin/env bash
# Sourced by lab.sh. Starts n8n, creates its owner and credentials, publishes the
# workflows and makes Wazuh forward the matching alerts. Safe to run again:
# workflows are replaced by the versions in stacks/n8n/workflows/.

N8N_URL=http://127.0.0.1:5678
N8N_OWNER=analyst@soar.lab

n8n_up() { curl -fs "$N8N_URL/healthz/readiness"; }

n8n_credentials() {
  jq -n '[
    {id: "lab-thehive", name: "TheHive service account", type: "httpHeaderAuth", data: {name: "Authorization", value: ("Bearer " + env.THEHIVE_API_KEY)}},
    {id: "lab-cortex", name: "Cortex", type: "httpHeaderAuth", data: {name: "Authorization", value: ("Bearer " + env.CORTEX_API_KEY)}},
    {id: "lab-wazuh-webhook", name: "Wazuh webhook token", type: "httpHeaderAuth", data: {name: "X-Lab-Token", value: env.N8N_WEBHOOK_TOKEN}},
    {id: "lab-wazuh-api", name: "Wazuh API", type: "httpBasicAuth", data: {user: "wazuh-wui", password: env.WAZUH_API_PASSWORD}}
  ]'
}

setup_n8n_owner() {
  local code
  code=$(api GET "$N8N_URL/rest/settings")
  expect "n8n settings read" "$code"
  if [ "$(jq -r '.data.userManagement.showSetupOnFirstLoad' "$RESP")" = true ]; then
    code=$(BODY=$(jq -n --arg e "$N8N_OWNER" '{email: $e, firstName: "SOC", lastName: "Analyst", password: env.N8N_OWNER_PASSWORD}') \
      api POST "$N8N_URL/rest/owner/setup")
    expect "n8n owner account" "$code"
  else
    echo "ok: n8n owner account (already there)"
  fi
}

import_n8n() {
  local out f id
  out=$(n8n_credentials | compose exec -T n8n sh -c \
    'umask 077; cat > /tmp/credentials.json; n8n import:credentials --input=/tmp/credentials.json 2>&1; r=$?; rm -f /tmp/credentials.json; exit $r') \
    || die "The n8n credentials were not imported: $(tail -n 5 <<<"$out")"
  echo "ok: credentials"
  for f in stacks/n8n/workflows/*.json; do
    id=$(jq -r .id "$f")
    out=$(compose exec -T n8n n8n import:workflow --input="/workflows/$(basename "$f")" 2>&1 </dev/null) \
      && out=$(compose exec -T n8n n8n publish:workflow --id="$id" 2>&1 </dev/null) \
      || die "$(basename "$f") was not imported: $(tail -n 5 <<<"$out")"
    echo "ok: $(jq -r .name "$f")"
  done
}

up_n8n() {
  if [ -z "${THEHIVE_API_KEY:-}" ] || [ -z "${CORTEX_API_KEY:-}" ]; then die "Run './lab.sh up thehive' first."; fi
  say "Starting n8n"
  compose up -d n8n || fail_with_logs "n8n did not start." n8n
  wait_for 240 "n8n" n8n_up || fail_with_logs "n8n did not start." n8n
  setup_n8n_owner
  say "Importing credentials and workflows"
  import_n8n
  compose restart n8n
  sleep 5
  wait_for 240 "n8n" n8n_up || fail_with_logs "n8n did not restart." n8n
  say "Connecting Wazuh to n8n"
  compose up -d --no-deps --force-recreate wazuh.manager
  wait_for 300 "Wazuh API" api_ok || fail_with_logs "The Wazuh manager did not restart." wazuh.manager
  if [ -n "$(compose ps -q victim)" ]; then
    wait_for 240 "Wazuh agent" agent_ok || fail_with_logs "The agent did not reconnect." victim wazuh.manager
  fi
}
