#!/usr/bin/env bash
# Runs inside the Linux host (the soar-lab VM). Entry point for the whole lab.
#   ./lab.sh install      install Docker and the host settings (once, uses sudo)
#   ./lab.sh up wazuh     start the Wazuh manager, indexer and dashboard
#   ./lab.sh up endpoints build and start the victim and the attacker
#   ./lab.sh up thehive   start TheHive and Cortex, and connect OTX and VirusTotal
#   ./lab.sh up n8n       start n8n, publish the workflows and connect Wazuh to them
#   ./lab.sh scenario 1   run attack scenario 1 (add --verify after you approve)
#   ./lab.sh scenario 2   run attack scenario 2 (malicious file + cron persistence)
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
  local files=(-f compose.yml -f stacks/wazuh/compose.yml -f lab/compose.yml -f stacks/thehive/compose.yml -f stacks/n8n/compose.yml)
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

# wait_alert <rule id> <seconds>: waits for a Wazuh alert of that rule to appear
wait_alert() {
  local rid=$1 limit=$2 start=$SECONDS
  echo "Waiting for Wazuh rule $rid (up to ${limit}s)"
  until compose exec -T wazuh.manager sh -c "grep -F '\"id\":\"$rid\"' /var/ossec/logs/alerts/alerts.json 2>/dev/null | tail -1" | grep -q .; do
    [ $((SECONDS - start)) -lt "$limit" ] || return 1
    sleep 3
  done
  echo "Rule $rid fired after $((SECONDS - start))s"
  mkdir -p "${EVDIR:-evidence/scenario-1}"
  compose exec -T wazuh.manager sh -c "grep -F '\"id\":\"$rid\"' /var/ossec/logs/alerts/alerts.json | tail -1" \
    | tee -a "${EVDIR:-evidence/scenario-1}/alerts-$rid.json" \
    | jq -c '{rule: .rule.id, desc: .rule.description, srcip: .data.srcip, mitre: .rule.mitre.id}' 2>/dev/null || true
}

cmd_scenario() {
  need_docker
  make_secrets
  [ -n "$(compose ps -q n8n)" ] || die "n8n is not running. Run './lab.sh up n8n' first."
  case "${1:-}" in
    1) if [ "${2:-}" = "--verify" ]; then . scenarios/verify-scenario-1.sh; else . scenarios/scenario-1-ssh.sh; fi ;;
    2) if [ "${2:-}" = "--verify" ]; then . scenarios/verify-scenario-2.sh; else . scenarios/scenario-2-file.sh; fi ;;
    *) die "Use: ./lab.sh scenario 1|2 [--verify]" ;;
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
    *) die "Use: ./lab.sh up wazuh | endpoints | thehive | n8n" ;;
  esac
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
  compose)   need_docker; shift; compose "$@" ;;
  *)         sed -n '2,14p' "$0"; exit 1 ;;
esac
