#!/usr/bin/env bash
# Sourced by lab.sh. Prepares TheHive and Cortex, then creates the accounts, the
# API keys and the OTX and VirusTotal analyzers through their APIs.
# Every step can be run again. The bootstrap calls follow StrangeBee's own scripts.

TH_GEN=stacks/thehive/generated
TH_URL=http://127.0.0.1:9000/thehive
CX_URL=http://127.0.0.1:9001/cortex
TH_ORG=soar-lab
TH_ANALYST=analyst@soar.lab
TH_BOT=soar-bot@soar.lab
CX_USER=soar_admin

thehive_files() {
  mkdir -p "$TH_GEN"/cassandra/{data,logs} "$TH_GEN"/elasticsearch/{data,logs} \
    "$TH_GEN"/thehive/{files,logs} "$TH_GEN"/cortex/{jobs,logs,neurons/analyzers,neurons/responders}
  local app
  for app in thehive cortex; do
    [ -f "$TH_GEN/$app/secret.conf" ] || printf 'play.http.secret.key="%s"\n' "$(random 32)" > "$TH_GEN/$app/secret.conf"
  done
  cat > "$TH_GEN/thehive/index.conf" <<CONF
db.janusgraph.index.search {
  backend = elasticsearch
  hostname = ["elasticsearch"]
  index-name = thehive
  elasticsearch.http.auth {
    type = "basic"
    basic {
      username = "elastic"
      password = "$ELASTIC_PASSWORD"
    }
  }
}
CONF
  cat > "$TH_GEN/cortex/index.conf" <<CONF
search {
  index = cortex
  user = "elastic"
  password = "$ELASTIC_PASSWORD"
}
CONF
}

# api <METHOD> <URL> [curl options]; the JSON body, if any, is read from $BODY.
# Prints the HTTP status. The response is left in $RESP.
RESP=$(mktemp); COOKIES=$(mktemp); trap 'rm -f "$RESP" "$COOKIES"' EXIT
api() {
  local method=$1 url=$2; shift 2
  local args=(-s -o "$RESP" -w '%{http_code}' --connect-timeout 5 --max-time 60 -X "$method" "$@")
  if [ -n "${BODY:-}" ]; then
    printf '%s' "$BODY" | curl "${args[@]}" -H 'Content-Type: application/json' --data-binary @- "$url" || true
  else
    curl "${args[@]}" "$url" || true
  fi
}
th() { api "$1" "$TH_URL$2" -u "admin@thehive.local:${TH_PASS:-$THEHIVE_ADMIN_PASSWORD}"; }
cx() { api "$1" "$CX_URL$2" -b "$COOKIES" -c "$COOKIES"; }
cx_key() { api "$1" "$CX_URL$2" -H "Authorization: Bearer $CORTEX_API_KEY"; }

# expect <description> <status> : stops unless the status is 2xx
expect() {
  case "$2" in
    2??) echo "ok: $1" ;;
    *) die "$1 failed (HTTP $2): $(head -c 600 "$RESP")" ;;
  esac
}
# ensure <th|cx> <description> <GET path> <POST path> ; body in $BODY
ensure() {
  local code; code=$(BODY='' "$1" GET "$3")
  if [ "$code" = 200 ]; then echo "ok: $2 (already there)"; else expect "$2" "$("$1" POST "$4")"; fi
}

thehive_up() { [ "$(api GET "$TH_URL/api/status")" = 200 ]; }
cortex_up() { [ "$(api GET "$CX_URL/api/status")" = 200 ]; }

setup_thehive_accounts() {
  say "TheHive accounts"
  if [ "$(th GET /api/v1/user/current)" != 200 ]; then
    # First start: replace the public default password
    [ "$(TH_PASS=secret th GET /api/v1/user/current)" = 200 ] || die "Cannot log in to TheHive as admin (HTTP response: $(head -c 300 "$RESP"))"
    local code
    code=$(BODY=$(jq -n '{password: env.THEHIVE_ADMIN_PASSWORD}') TH_PASS=secret th POST /api/v1/user/admin@thehive.local/password/set)
    expect "default admin password replaced" "$code"
    [ "$(th GET /api/v1/user/current)" = 200 ] || die "The new TheHive admin password does not work."
  fi
  BODY=$(jq -n --arg n $TH_ORG '{name: $n, description: "SOAR mini-project lab"}') \
    ensure th "organisation $TH_ORG" "/api/v1/organisation/$TH_ORG" /api/v1/organisation
  BODY=$(jq -n --arg l $TH_ANALYST --arg o $TH_ORG '{login: $l, name: "SOC Analyst", organisation: $o, profile: "org-admin", password: env.THEHIVE_ANALYST_PASSWORD}') \
    ensure th "analyst account" "/api/v1/user/$TH_ANALYST" /api/v1/user
  BODY=$(jq -n --arg l $TH_BOT --arg o $TH_ORG '{login: $l, name: "SOAR workflows", type: "Service", organisation: $o, profile: "analyst"}') \
    ensure th "service account for the workflows" "/api/v1/user/$TH_BOT" /api/v1/user

  if [ -z "${THEHIVE_API_KEY:-}" ] || [ "$(api GET "$TH_URL/api/v1/user/current" -H "Authorization: Bearer $THEHIVE_API_KEY")" != 200 ]; then
    expect "workflow API key" "$(th POST "/api/v1/user/$TH_BOT/key/renew")"
    save_var THEHIVE_API_KEY "$(tr -d '"[:space:]' < "$RESP")"
  fi
}

setup_cortex_accounts() {
  say "Cortex accounts"
  expect "Cortex database" "$(BODY='{}' cx POST /api/maintenance/migrate)"
  local login code
  login=$(jq -n '{user: "admin", password: env.CORTEX_ADMIN_PASSWORD}')
  if [ "$(BODY=$login cx POST /api/login)" != 200 ]; then
    code=$(BODY=$(jq -n '{login: "admin", name: "admin", password: env.CORTEX_ADMIN_PASSWORD, roles: ["superadmin"], organization: "cortex"}') cx POST /api/user)
    expect "Cortex superadmin" "$code"
    expect "Cortex login" "$(BODY=$login cx POST /api/login)"
  fi
  BODY=$(jq -n --arg n $TH_ORG '{name: $n, description: "SOAR mini-project lab", status: "Active"}') \
    ensure cx "organisation $TH_ORG" "/api/organization/$TH_ORG" /api/organization
  BODY=$(jq -n --arg l $CX_USER --arg o $TH_ORG '{login: $l, name: "SOAR lab", password: env.CORTEX_USER_PASSWORD, roles: ["read","analyze","orgadmin"], organization: $o}') \
    ensure cx "organisation admin" "/api/user/$CX_USER" /api/user

  if [ -z "${CORTEX_API_KEY:-}" ] || [ "$(cx_key GET /api/user/current)" != 200 ]; then
    expect "Cortex API key" "$(cx POST "/api/user/$CX_USER/key/renew")"
    save_var CORTEX_API_KEY "$(tr -d '"[:space:]' < "$RESP")"
  fi
}

# enable_analyzer <name> <settings as JSON>
enable_analyzer() {
  local id enabled
  expect "catalogue read for $1" "$(cx_key GET '/api/analyzerdefinition?range=all')"
  id=$(jq -r --arg n "$1" '[.[] | select(.name == $n)] | sort_by(.version | split(".") | map(tonumber? // 0)) | last | .id // empty' "$RESP")
  [ -n "$id" ] || die "$1 is not in the Cortex catalogue. Cortex downloads it at start: check the Internet access of the VM."
  expect "enabled analyzers read" "$(cx_key GET '/api/analyzer?range=all')"
  enabled=$(jq -r --arg n "$id" '.[] | select(.name == $n) | .id' "$RESP" | head -1)
  BODY=$(jq -n --arg n "$id" --argjson c "$2" '{name: $n, jobCache: 10, jobTimeout: 10,
    configuration: ({auto_extract_artifacts: false, check_tlp: true, max_tlp: 2, check_pap: true, max_pap: 2} + $c)}')
  if [ -n "$enabled" ]; then
    expect "$id updated" "$(BODY=$(jq -c '{jobCache, jobTimeout, configuration}' <<<"$BODY") cx_key PATCH "/api/analyzer/$enabled")"
  else
    expect "$id enabled" "$(cx_key POST "/api/organization/analyzer/$id")"
  fi
  BODY=
}

setup_analyzers() {
  say "Threat intelligence analyzers"
  OTX_API_KEY=$(user_key OTX_API_KEY); VIRUSTOTAL_API_KEY=$(user_key VIRUSTOTAL_API_KEY)
  export OTX_API_KEY VIRUSTOTAL_API_KEY
  if [ -z "$OTX_API_KEY" ] || [ -z "$VIRUSTOTAL_API_KEY" ]; then
    die "OTX_API_KEY and VIRUSTOTAL_API_KEY must be set in .env"
  fi
  enable_analyzer OTXQuery "$(jq -n '{key: env.OTX_API_KEY}')"
  # No rescans or sample downloads: they would burn the free VirusTotal quota
  enable_analyzer VirusTotal_GetReport "$(jq -n '{key: env.VIRUSTOTAL_API_KEY, polling_interval: 20, rescan_hash_older_than_days: 36500,
    highlighted_antivirus: [], download_sample: false, download_sample_if_highlighted: false}')"
}

connect_cortex_to_thehive() {
  say "Connecting Cortex to TheHive"
  local code
  code=$(BODY=$(jq -n '{statusCheckInterval: "1 minute", refreshDelay: "5 seconds", maxRetryOnError: 3, jobTimeout: "3 hours",
    servers: [{name: "cortex", url: "http://cortex:9001/cortex", auth: {type: "bearer", key: env.CORTEX_API_KEY},
      wsConfig: {proxy: {state: "disabled", protocol: "http", auth: {}}, ssl: {loose: {acceptAnyCertificate: false}, trustManager: {}}},
      filterOrganization: "all", includedTheHiveOrganisations: ["*"], excludedTheHiveOrganisations: []}]}') th PUT /api/v1/admin/config/cortex)
  expect "Cortex registered in TheHive" "$code"
}

up_thehive() {
  thehive_files
  say "Starting TheHive and Cortex (the first run downloads several GB)"
  compose up -d cassandra elasticsearch thehive cortex || fail_with_logs "A container did not start." cassandra elasticsearch thehive cortex
  wait_for 420 "Cortex" cortex_up || fail_with_logs "Cortex did not start." cortex
  wait_for 600 "TheHive" thehive_up || fail_with_logs "TheHive did not start." thehive
  setup_thehive_accounts
  setup_cortex_accounts
  setup_analyzers
  connect_cortex_to_thehive
}
