#!/usr/bin/env bash
# Runs inside the Linux host (the soar-lab VM). Entry point for the whole lab.
#   ./lab.sh install      install Docker and the host settings (once, uses sudo)
#   ./lab.sh up wazuh     start the Wazuh manager, indexer and dashboard
#   ./lab.sh up endpoints build and start the victim and the attacker
#   ./lab.sh up thehive   start TheHive and Cortex, and connect OTX and VirusTotal
#   ./lab.sh up n8n       start n8n, publish the workflows and connect Wazuh to them
#   ./lab.sh scenario 1   run attack scenario 1 (add --verify after you approve)
#   ./lab.sh scenario 2   run attack scenario 2 (malicious file + cron persistence)
#   ./lab.sh up tracecat  start Tracecat (AI workflow); frees memory by stopping n8n + dashboard
#   ./lab.sh scenario 3   run attack scenario 3 (web shell + obfuscated command)
#   ./lab.sh wire-tracecat <url>  point Wazuh at the imported Tracecat workflow webhook
#   ./lab.sh tracecat-secrets  save the workflow 3 secrets in Tracecat and test them
#   ./lab.sh check-ollama  check that Tracecat (tc-executor) can reach the Ollama model
#   ./lab.sh smoke [wazuh|thehive|n8n]  check that the stack really works
#   ./lab.sh status       containers, memory and agents
#   ./lab.sh passwords    show the generated logins
#   ./lab.sh compose ...  run any docker compose command on the project
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
umask 022

export COMPOSE_PROGRESS=${COMPOSE_PROGRESS:-plain}
LAB_UID=$(id -u); LAB_GID=$(id -g); LAB_DIR=$PWD
DOCKER_GID=$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 0)
export LAB_UID LAB_GID LAB_DIR DOCKER_GID
GEN=stacks/wazuh/generated

say() { printf '\n== %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

compose() {
  local files=(-f compose.yml -f stacks/wazuh/compose.yml -f lab/compose.yml -f stacks/thehive/compose.yml -f stacks/n8n/compose.yml -f stacks/tracecat/compose.yml)
  local envs=(--env-file .env.generated)
  [ -f .env ] && envs+=(--env-file .env)
  docker compose --project-directory . "${files[@]}" "${envs[@]}" "$@"
}

# wait_for <seconds> <description> <command...>
wait_for() {
  local limit=$1 what=$2 start=$SECONDS; shift 2
  echo "Waiting for $what (up to ${limit}s)"
  until "$@" >/dev/null 2>&1; do
    [ $((SECONDS - start)) -lt "$limit" ] || return 1
    sleep 5
  done
  echo "$what: ready after $((SECONDS - start))s"
}

cmd_install() {
  say "Packages"
  local apt=(sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -o DPkg::Lock::Timeout=600 -q)
  "${apt[@]}" update
  "${apt[@]}" install -y ca-certificates curl jq openssl apache2-utils
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck source=/dev/null
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  "${apt[@]}" update
  "${apt[@]}" install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

  say "Host settings"
  echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-soar-lab.conf
  sudo sysctl -q --system
  sudo usermod -aG docker "$USER"

  say "Check"
  sudo docker run --rm hello-world | sed -n '2p'
  docker compose version
  sysctl vm.max_map_count
  echo "Docker is installed."
}

need_docker() {
  docker info >/dev/null 2>&1 || die "Docker is not usable by $USER. Run './lab.sh install', then log in again."
}

random() { openssl rand -hex "$1"; }

# save_var <name> <value>: stores a generated secret and exports it
save_var() {
  touch .env.generated; chmod 600 .env.generated
  sed -i "/^$1=/d" .env.generated
  printf '%s=%s\n' "$1" "$2" >> .env.generated
  export "$1=$2"
}

# user_key <name>: value typed by the user in .env, without quotes or spaces
user_key() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- | tr -d "\"' \r" || true; }

# Creates the lab passwords once. Later runs keep them and add the missing ones.
make_secrets() {
  touch .env.generated; chmod 600 .env.generated
  set -a
  # shellcheck source=/dev/null
  . ./.env.generated
  set +a
  local v
  for v in WAZUH_INDEXER_PASSWORD WAZUH_DASHBOARD_PASSWORD ELASTIC_PASSWORD \
           THEHIVE_ADMIN_PASSWORD THEHIVE_ANALYST_PASSWORD CORTEX_ADMIN_PASSWORD CORTEX_USER_PASSWORD \
           N8N_ENCRYPTION_KEY N8N_WEBHOOK_TOKEN; do
    [ -n "${!v:-}" ] || save_var "$v" "$(random 14)"
  done
  for v in TRACECAT__SERVICE_KEY TRACECAT__SIGNING_SECRET TRACECAT__USER_AUTH_SECRET \
           TRACECAT__POSTGRES_PASSWORD TEMPORAL__POSTGRES_PASSWORD TRACECAT_ADMIN_PASSWORD; do
    [ -n "${!v:-}" ] || save_var "$v" "$(random 16)"
  done
  # Tracecat's DB encryption key must be a url-safe base64 Fernet key (32 bytes)
  [ -n "${TRACECAT__DB_ENCRYPTION_KEY:-}" ] || save_var TRACECAT__DB_ENCRYPTION_KEY "$(openssl rand 32 | base64 | tr -d '\n' | tr '+/' '-_')"
  [ -n "${WAZUH_API_PASSWORD:-}" ] || save_var WAZUH_API_PASSWORD "Lab-9$(random 12)"
  [ -n "${N8N_OWNER_PASSWORD:-}" ] || save_var N8N_OWNER_PASSWORD "Lab-9$(random 12)"
  [ -n "${WAZUH_CLUSTER_KEY:-}" ] || save_var WAZUH_CLUSTER_KEY "$(random 16)"
  mkdir -p "$GEN/certs"

  if [ ! -f "$GEN/internal_users.yml" ]; then
    local admin_hash kibana_hash
    admin_hash=$(htpasswd -niBC 12 x <<<"$WAZUH_INDEXER_PASSWORD" | head -1 | cut -d: -f2)
    kibana_hash=$(htpasswd -niBC 12 x <<<"$WAZUH_DASHBOARD_PASSWORD" | head -1 | cut -d: -f2)
    cat > "$GEN/internal_users.yml" <<YML
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$admin_hash"
  reserved: true
  backend_roles:
  - "admin"
  description: "Lab admin user"

kibanaserver:
  hash: "$kibana_hash"
  reserved: true
  description: "Dashboard service user"
YML
  fi

  if [ ! -f "$GEN/wazuh.yml" ]; then
    cat > "$GEN/wazuh.yml" <<YML
hosts:
  - 1513629884013:
      url: "https://wazuh.manager"
      port: 55000
      username: wazuh-wui
      password: "$WAZUH_API_PASSWORD"
      run_as: true
YML
  fi

  if [ ! -f "$GEN/certs/wazuh.dashboard.pem" ]; then
    say "Generating TLS certificates"
    compose run --rm wazuh-certs
    [ -f "$GEN/certs/wazuh.dashboard.pem" ] || die "The certificates were not created."
  fi
}

indexer_ok() {
  curl -fsk -u "admin:$WAZUH_INDEXER_PASSWORD" https://127.0.0.1:9200/_cluster/health | jq -e '.status != "red"'
}
api_ok() { curl -fsk -u "wazuh-wui:$WAZUH_API_PASSWORD" -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true'; }
dashboard_ok() { curl -fsk -o /dev/null https://127.0.0.1/app/login; }
agent_ok() { compose exec -T wazuh.manager /var/ossec/bin/agent_control -l | grep -q 'victim-web01.*Active'; }

# new_alert <rule id>: the last alert of that rule raised since the scenario started
new_alert() {
  compose exec -T wazuh.manager sh -c "grep -F '\"id\":\"$1\"' /var/ossec/logs/alerts/alerts.json 2>/dev/null | tail -20" \
    | jq -c --arg id "$1" --arg since "${SCENARIO_START:-}" 'select(.rule.id == $id and .timestamp >= $since)' | tail -1
}

# wait_alert <rule id> <seconds>: waits for a new Wazuh alert of that rule
wait_alert() {
  local rid=$1 limit=$2 start=$SECONDS found="" dir=${EVDIR:-evidence/scenario-1}
  echo "Waiting for Wazuh rule $rid (up to ${limit}s)"
  while :; do
    found=$(new_alert "$rid" || true)
    [ -z "$found" ] || break
    [ $((SECONDS - start)) -lt "$limit" ] || return 1
    sleep 3
  done
  echo "Rule $rid fired after $((SECONDS - start))s"
  mkdir -p "$dir"
  printf '%s\n' "$found" >> "$dir/alerts-$rid.json"
  jq -c '{rule: .rule.id, desc: .rule.description, srcip: .data.srcip, mitre: .rule.mitre.id}' <<<"$found"
}

# new_case <tag>: the last TheHive case with that tag created since the scenario started
new_case() {
  local code
  code=$(BODY='{"query":[{"_name":"listCase"},{"_name":"sort","_fields":[{"_createdAt":"desc"}]},{"_name":"page","from":0,"to":20}]}' \
    api POST "$TH_URL/api/v1/query?name=lab-cases" -H "Authorization: Bearer $THEHIVE_API_KEY")
  [ "$code" = 200 ] || { echo "TheHive query failed (HTTP $code)" >&2; return 0; }
  jq -c --arg tag "$1" --argjson since "$SCENARIO_START_MS" \
    '[.[] | select((.tags | index($tag)) and ._createdAt >= $since)] | first // empty' "$RESP"
}

# Saves the secrets of workflow 3 in Tracecat, then tests the Wazuh login with them
cmd_tracecat_secrets() {
  need_docker
  make_secrets
  [ -n "$(compose ps -q tc-api)" ] || die "Tracecat is not running. Run './lab.sh up tracecat' first."
  [ -n "${THEHIVE_API_KEY:-}" ] || die "No TheHive key yet. Run './lab.sh up thehive' first."
  say "Saving the Tracecat secrets"
  LAB_THEHIVE_KEY=$THEHIVE_API_KEY LAB_WAZUH_PASSWORD=$WAZUH_API_PASSWORD \
    compose exec -T -e LOG_LEVEL=ERROR -e LAB_THEHIVE_KEY -e LAB_WAZUH_PASSWORD tc-api python - < stacks/tracecat/set-secrets.py \
    || die "The secrets were not saved."
  say "Testing the Wazuh login from Tracecat"
  compose exec -T -e LOG_LEVEL=ERROR tc-executor python - < stacks/tracecat/check-wazuh-login.py \
    || die "Workflow 3 would fail at its Wazuh login step."
}

cmd_wire_tracecat() {
  make_secrets
  local url=$1
  case "$url" in
    http://*|https://*) : ;;
    *) die "Usage: ./lab.sh wire-tracecat <tracecat-webhook-url>" ;;
  esac
  # The browser shows the address on the laptop; Wazuh reaches Tracecat by its name
  url=${url/#http:\/\/localhost:8080/http://tracecat}
  save_var TRACECAT_WEBHOOK_URL "$url"
  say "Applying the Tracecat webhook to Wazuh (recreating the manager)"
  compose up -d --no-deps --force-recreate wazuh.manager || fail_with_logs "manager recreate failed" wazuh.manager
  wait_for 300 "Wazuh API" api_ok || fail_with_logs "The manager did not restart." wazuh.manager
  if [ -n "$(compose ps -q victim)" ]; then
    wait_for 240 "Wazuh agent" agent_ok || fail_with_logs "The agent did not reconnect." victim wazuh.manager
  fi
  echo "Done. Wazuh now forwards web-shell command alerts (rule 100106) to Tracecat."
}

# Recreates the manager so it re-reads the mounted rule files (/wazuh-config-mount
# is copied into /var/ossec on start), then waits until the API and agent are ready.
cmd_reload_rules() {
  need_docker
  make_secrets
  say "Reloading Wazuh rules (recreating the manager)"
  compose up -d --no-deps --force-recreate wazuh.manager || fail_with_logs "manager recreate failed" wazuh.manager
  wait_for 300 "Wazuh API" api_ok || fail_with_logs "The manager did not restart." wazuh.manager
  if [ -n "$(compose ps -q victim)" ]; then
    wait_for 240 "Wazuh agent" agent_ok || fail_with_logs "The agent did not reconnect." victim wazuh.manager
  fi
  echo "Rules reloaded. The custom rules (including 100104) are active."
}

# Checks that the Tracecat executor container can reach the Ollama model on the
# Windows host (http://10.0.2.2:11434) and that qwen3:4b is present. The AI step
# of scenario 3 fails silently (visible only in the Tracecat run) if it cannot,
# so this preflight catches a host-binding or firewall problem up front.
cmd_check_ollama() {
  need_docker
  [ -n "$(compose ps -q tc-executor)" ] || die "tc-executor is not running. Run './lab.sh up tracecat' first."
  say "Checking that tc-executor can reach Ollama at 10.0.2.2:11434"
  compose exec -T tc-executor python -c '
import json, sys, urllib.request
try:
    r = urllib.request.urlopen("http://10.0.2.2:11434/api/tags", timeout=6)
    names = [m.get("name", "") for m in json.load(r).get("models", [])]
    print("OK: Ollama is reachable from tc-executor.")
    print("    Models:", ", ".join(names) or "(none installed)")
    print("    qwen3:4b present:", any("qwen3:4b" in n for n in names))
except Exception as e:
    print("FAIL: tc-executor cannot reach Ollama ->", repr(e))
    print("    On Windows: set OLLAMA_HOST=0.0.0.0, restart Ollama, allow port 11434 through the firewall.")
    sys.exit(1)
'
}

# Posts a KNOWN payload to the Tracecat webhook using the same mechanism the
# integration uses (manager's bundled python + requests), to isolate whether the
# webhook drops the POST body (Caddy/Tracecat) or whether the real alert is at fault.
cmd_test_webhook() {
  need_docker
  local url
  url=$(compose exec -T wazuh.manager cat /var/ossec/etc/tracecat_webhook_url 2>/dev/null | tr -d '\r\n')
  [ -n "$url" ] || die "No Tracecat webhook URL set. Run wire-tracecat first."
  say "Posting a KNOWN test payload to the Tracecat webhook"
  echo "URL: $url"
  compose exec -T -e TC_URL="$url" wazuh.manager /var/ossec/framework/python/bin/python3 -c 'import os,requests
url=os.environ["TC_URL"]
payload={"id":"TEST123","timestamp":"now","rule":{"id":"100106","description":"TEST webhook payload"},"agent":{"id":"001","name":"test-host"},"full_log":"GET /upload.php?cmd=aWQ7IGNhdCAvZXRjL3Bhc3N3ZA== HTTP/1.1 200"}
try:
    r=requests.post(url,json=payload,timeout=15); print("HTTP",r.status_code); print("resp:",r.text[:300])
except Exception as e:
    print("ERROR:",repr(e))'
  echo ""
  echo "In Tracecat, open the Runs tab: the newest run is this one. (The panel in the editor only shows runs started with the Run button.)"
}

# Diagnoses why a FIM rule (e.g. 100104) may not fire: shows the monitored
# directories in the RUNNING agent, realtime-registration lines from its log,
# whether the test file exists, and the agent's connection state.
cmd_diag_fim() {
  need_docker
  say "1. Monitored directories in the running victim agent"
  compose exec -T victim grep -n 'directories' /var/ossec/etc/ossec.conf || echo "  (no <directories> lines found!)"
  say "2. Realtime / FIM lines in the agent log (last 20)"
  compose exec -T victim sh -c "grep -iE 'realtime|rootcheck|syscheck.*started|Unable to add|No such' /var/ossec/logs/ossec.log 2>/dev/null | tail -n 20" || echo "  (none)"
  say "3. Does the dropped web shell exist on the victim?"
  compose exec -T victim ls -la /var/www/html/ 2>/dev/null || echo "  (/var/www/html missing)"
  say "4. Agent connection state (on the manager)"
  compose exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null || echo "  (manager not reachable)"
  say "5. Most recent syscheck alerts on the manager (any path)"
  compose exec -T wazuh.manager sh -c "grep -F '\"syscheck\"' /var/ossec/logs/alerts/alerts.json 2>/dev/null | tail -n 3 | sed 's/.\{400\}$//'" || echo "  (none yet)"
}

cmd_scenario() {
  need_docker
  make_secrets
  SCENARIO_START=$(date -u +%Y-%m-%dT%H:%M:%S); SCENARIO_START_MS=$(date +%s)000
  # Scenarios 1 and 2 drive n8n; scenario 3 drives Tracecat. Require only what the
  # chosen scenario needs (up tracecat stops n8n to free memory, so it is fine for
  # n8n to be down when running scenario 3).
  case "${1:-}" in
    1|2) [ -n "$(compose ps -q n8n)" ] || die "n8n is not running. Run './lab.sh up n8n' first." ;;
    3)   [ -n "$(compose ps -q tc-api)" ] || die "Tracecat is not running. Run './lab.sh up tracecat' first." ;;
  esac
  case "${1:-}" in
    1) if [ "${2:-}" = "--verify" ]; then . scenarios/verify-scenario-1.sh; else . scenarios/scenario-1-ssh.sh; fi ;;
    2) if [ "${2:-}" = "--verify" ]; then . scenarios/verify-scenario-2.sh; else . scenarios/scenario-2-file.sh; fi ;;
    3) case "${2:-}" in
         --approve) die "Approve in TheHive: open the case, Tasks tab, and complete the approval task." ;;
         --verify)  . scenarios/verify-scenario-3.sh ;;
         *)         . scenarios/scenario-3-webshell.sh ;;
       esac ;;
    *) die "Use: ./lab.sh scenario 1|2|3 [--verify]" ;;
  esac
}

fail_with_logs() {
  compose ps -a || true
  local msg=$1; shift
  compose logs --tail 60 "$@" || true
  die "$msg"
}

cmd_up() {
  need_docker
  make_secrets
  case "${1:-}" in
    wazuh)
      say "Starting Wazuh (the first run downloads several GB)"
      compose up -d wazuh.indexer wazuh.manager wazuh.dashboard
      wait_for 300 "Wazuh indexer" indexer_ok || fail_with_logs "The indexer did not start." wazuh.indexer
      wait_for 300 "Wazuh API" api_ok || fail_with_logs "The manager API did not start." wazuh.manager
      wait_for 300 "Wazuh dashboard" dashboard_ok || fail_with_logs "The dashboard did not start." wazuh.dashboard
      ;;
    endpoints)
      say "Starting the victim and the attacker"
      compose up -d --build victim attacker
      wait_for 180 "Wazuh agent" agent_ok || fail_with_logs "The agent did not connect." victim
      ;;
    thehive) up_thehive ;;
    n8n)     up_n8n ;;
    tracecat) up_tracecat ;;
    *) die "Use: ./lab.sh up wazuh | endpoints | thehive | n8n | tracecat" ;;
  esac
  cmd_status
}

tracecat_up() { curl -fs http://127.0.0.1:8080/api/health >/dev/null 2>&1 || curl -fs http://127.0.0.1:8080/ >/dev/null 2>&1; }

up_tracecat() {
  say "Freeing memory for Tracecat (stopping n8n and the Wazuh dashboard)"
  compose stop n8n wazuh.dashboard 2>/dev/null || true
  say "Starting Tracecat (the first run downloads several GB)"
  compose up -d tc-postgres tc-temporal-postgres tc-temporal tc-executor tc-worker tc-api tc-ui tc-caddy \
    || fail_with_logs "A Tracecat container did not start." tc-api tc-worker tc-executor
  wait_for 420 "Tracecat UI" tracecat_up || fail_with_logs "Tracecat did not start." tc-api tc-ui tc-caddy
  say "Tracecat is up at http://localhost:8080"
  echo "First time: create your account there, import stacks/tracecat/workflows/wf3-webshell-ai.yml, then follow the README."
  cmd_status
}

cmd_status() {
  need_docker
  say "Containers"
  compose ps -a --format 'table {{.Service}}\t{{.Status}}'
  say "Memory"
  free -h
  docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'
  say "Agents"
  compose exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null || echo "manager not running"
}

cmd_passwords() {
  [ -f .env.generated ] || die "Nothing generated yet. Run './lab.sh up wazuh'."
  # shellcheck source=/dev/null
  . ./.env.generated
  row() { printf '%-16s %-32s %-22s %s\n' "$@"; }
  row SERVICE ADDRESS USER PASSWORD
  row "Wazuh" https://localhost:8443 admin "$WAZUH_INDEXER_PASSWORD"
  [ -n "${THEHIVE_API_KEY:-}" ] || return 0
  row "TheHive" http://localhost:9000/thehive "$TH_ANALYST" "$THEHIVE_ANALYST_PASSWORD"
  row "TheHive (admin)" http://localhost:9000/thehive admin@thehive.local "$THEHIVE_ADMIN_PASSWORD"
  row "Cortex" http://localhost:9001/cortex "$CX_USER" "$CORTEX_USER_PASSWORD"
  [ -n "${N8N_OWNER_PASSWORD:-}" ] || return 0
  row "n8n" http://localhost:5678 "$N8N_OWNER" "$N8N_OWNER_PASSWORD"
  [ -n "${TRACECAT_ADMIN_PASSWORD:-}" ] || return 0
  row "Tracecat" http://localhost:8080 "you create this on first login" "(you choose)"
  printf '\nTracecat secrets (Settings > Credentials):\n'
  printf '  secret "thehive"  key "api_key"   value %s\n' "$THEHIVE_API_KEY"
  printf '  secret "wazuh"    key "password"  value %s\n' "$WAZUH_API_PASSWORD"
}

cmd_smoke() {
  need_docker
  make_secrets
  # shellcheck source=/dev/null
  case "${1:-wazuh}" in
    wazuh)   . tests/smoke-wazuh.sh ;;
    thehive) . tests/smoke-thehive.sh ;;
    n8n)     . tests/smoke-n8n.sh ;;
    *) die "Use: ./lab.sh smoke wazuh | thehive | n8n" ;;
  esac
}

# shellcheck source=stacks/thehive/setup.sh
. stacks/thehive/setup.sh
# shellcheck source=stacks/n8n/setup.sh
. stacks/n8n/setup.sh

case "${1:-}" in
  install)   cmd_install ;;
  up)        cmd_up "${2:-}" ;;
  smoke)     cmd_smoke "${2:-}" ;;
  scenario)  cmd_scenario "${2:-}" "${3:-}" ;;
  status)    cmd_status ;;
  passwords) cmd_passwords ;;
  wire-tracecat) need_docker; cmd_wire_tracecat "${2:-}" ;;
  tracecat-secrets) cmd_tracecat_secrets ;;
  check-ollama)  cmd_check_ollama ;;
  diag-fim)      cmd_diag_fim ;;
  test-webhook)  cmd_test_webhook ;;
  reload-rules)  cmd_reload_rules ;;
  compose)   need_docker; shift; compose "$@" ;;
  *)         sed -n '2,19p' "$0"; exit 1 ;;
esac
